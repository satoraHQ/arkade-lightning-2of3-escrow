use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{c_int, c_void};
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::Mutex;
use std::time::Duration;

use ark_escrow::client::EscrowClient;
use ark_escrow::contract::{EscrowContract, EscrowOptions, SignerSet};
use ark_escrow::refresh::{RefreshIntent, RefreshVtxo};
use ark_escrow::spend_store::{FileSpendStore, PendingSpend, SpendStage, SpendStore};
use ark_escrow::verify::{BitcoinView, L1Output};
use ark_escrow::{FeeOutput, ReleaseMode, plan_release, spend};
use bitcoin::address::NetworkUnchecked;
use bitcoin::key::Keypair;
use bitcoin::secp256k1::{self, Secp256k1};
use bitcoin::{Address, Amount, Network, OutPoint, Psbt, TxOut, Txid, XOnlyPublicKey};
use magnus::error::ErrorType;
use magnus::prelude::*;
use magnus::scan_args::{get_kwargs, scan_args};
use magnus::value::{BoxValue, Opaque};
use magnus::{Error, Exception, Ruby, Value, function, method};
use tokio::runtime::Runtime;

// --- helpers ---

fn timeout_from_ms(timeout_ms: u64) -> Option<Duration> {
    (timeout_ms > 0).then(|| Duration::from_millis(timeout_ms))
}

fn to_magnus_err(e: impl std::fmt::Display) -> Error {
    #[allow(deprecated)]
    // Use debug formatting to get the full anyhow error chain
    Error::new(magnus::exception::runtime_error(), format!("{e:#}"))
}

fn hex_to_32_bytes(hex: &str) -> Result<[u8; 32], Error> {
    let hex = hex.strip_prefix("0x").unwrap_or(hex);
    if hex.len() != 64 {
        return Err(to_magnus_err(format!(
            "expected 64 hex chars, got {}",
            hex.len()
        )));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).map_err(to_magnus_err)?;
        out[i] = u8::from_str_radix(s, 16).map_err(to_magnus_err)?;
    }
    Ok(out)
}

fn parse_xonly(hex: &str) -> Result<XOnlyPublicKey, Error> {
    let bytes = hex_to_32_bytes(hex)?;
    XOnlyPublicKey::from_slice(&bytes).map_err(to_magnus_err)
}

fn parse_network(s: &str) -> Result<Network, Error> {
    match s {
        "mainnet" | "bitcoin" => Ok(Network::Bitcoin),
        "testnet" => Ok(Network::Testnet),
        "signet" | "mutinynet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        _ => Err(to_magnus_err(format!("unknown network: {s}"))),
    }
}

fn parse_secret_key(hex: &str) -> Result<Keypair, Error> {
    let secp = Secp256k1::new();
    let bytes = hex_to_32_bytes(hex)?;
    let sk = bitcoin::secp256k1::SecretKey::from_slice(&bytes).map_err(to_magnus_err)?;
    Ok(Keypair::from_secret_key(&secp, &sk))
}

fn psbt_to_base64(psbt: &Psbt) -> String {
    use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
    STANDARD.encode(psbt.serialize())
}

fn psbt_from_base64(s: &str) -> Result<Psbt, Error> {
    use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
    let bytes = STANDARD.decode(s).map_err(to_magnus_err)?;
    Psbt::deserialize(&bytes).map_err(to_magnus_err)
}

fn parse_signer_set(signer_set: &str) -> Result<SignerSet, Error> {
    match signer_set {
        "buyer_arbiter" => Ok(SignerSet::BuyerArbiter),
        "seller_arbiter" => Ok(SignerSet::SellerArbiter),
        "seller_buyer" => Ok(SignerSet::SellerBuyer),
        _ => Err(to_magnus_err(format!(
            "unknown signer_set: {signer_set}; expected 'buyer_arbiter', 'seller_arbiter', or 'seller_buyer'"
        ))),
    }
}

fn warn_deprecated(message: &str) {
    match Ruby::get() {
        Ok(ruby) => ruby.warning(message),
        Err(_) => eprintln!("warning: {message}"),
    }
}

fn parse_fee_outputs(fee_outputs: Vec<(String, u64)>) -> Result<Vec<FeeOutput>, Error> {
    fee_outputs
        .iter()
        .map(|(address, amount)| {
            let address = address.parse()?;
            Ok::<_, ark_core::Error>(FeeOutput {
                address,
                amount: Amount::from_sat(*amount),
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(to_magnus_err)
}

// --- GVL ---
//
// Ruby calls a native method with the GVL held, so a thread that sleeps in
// `block_on` keeps every other Ruby thread of the process from running.
// Network calls release it for the wait; the spend-store callbacks, the only
// Ruby code reached from inside such a call, take it back.

unsafe extern "C" {
    // Declared in ruby/thread.h, missing from the rb-sys bindings.
    fn ruby_thread_has_gvl_p() -> c_int;
}

struct GvlCall<F, R> {
    f: Option<F>,
    out: Option<std::thread::Result<R>>,
}

/// Unwinding out of an `extern "C"` function aborts the process, so a panic
/// is carried back to the caller and resumed there, where magnus turns it
/// into a Ruby exception as before.
unsafe extern "C" fn gvl_trampoline<F: FnOnce() -> R, R>(data: *mut c_void) -> *mut c_void {
    let call = unsafe { &mut *data.cast::<GvlCall<F, R>>() };
    if let Some(f) = call.f.take() {
        call.out = Some(catch_unwind(AssertUnwindSafe(f)));
    }
    std::ptr::null_mut()
}

/// Run `f` with the GVL released. `f` must not touch Ruby except through
/// [`with_gvl`].
///
/// No unblock function is passed, so `Thread#kill`, `Timeout` and friends
/// cannot cut `f` short: it is bounded by the client timeouts, as it was
/// while it held the GVL. Ruby delivers such an interrupt once `f` has
/// returned; it comes back as `Err` and the result of `f` is dropped. An
/// interrupt that is already pending is delivered before `f` runs at all.
fn without_gvl<F: FnOnce() -> R, R>(f: F) -> Result<R, Error> {
    let mut call = GvlCall {
        f: Some(f),
        out: None,
    };
    let data: *mut c_void = (&raw mut call).cast();
    // `rb_thread_call_without_gvl` checks interrupts before and after `f` and
    // may raise; `protect` keeps that from unwinding through the Rust frames
    // above.
    let interrupted = magnus::rb_sys::protect(|| unsafe {
        rb_sys::rb_thread_call_without_gvl(
            Some(gvl_trampoline::<F, R>),
            data,
            None,
            std::ptr::null_mut(),
        );
        rb_sys::Qnil as rb_sys::VALUE
    });
    match call.out.take() {
        Some(Ok(value)) => interrupted.map(|_| value),
        Some(Err(panic)) => resume_unwind(panic),
        // Raised by the check before `f`, which then never ran.
        None => Err(interrupted.expect_err("Ruby skips the callback only to raise")),
    }
}

/// Run `f` with the GVL held, taking it back if the caller is inside
/// [`without_gvl`]. Must be called on a Ruby thread.
fn with_gvl<F: FnOnce() -> R, R>(f: F) -> R {
    if unsafe { ruby_thread_has_gvl_p() } != 0 {
        return f();
    }
    let mut call = GvlCall {
        f: Some(f),
        out: None,
    };
    unsafe {
        rb_sys::rb_thread_call_with_gvl(Some(gvl_trampoline::<F, R>), (&raw mut call).cast())
    };
    match call.out.take() {
        Some(Ok(value)) => value,
        Some(Err(panic)) => resume_unwind(panic),
        None => unreachable!("Ruby runs the callback before returning"),
    }
}

// --- Callback-based SpendStore ---

thread_local! {
    /// An interrupt caught in a store callback, to raise once the call that
    /// reached the store returns. Boxed so the GC keeps the exception alive
    /// until then.
    static STORE_INTERRUPT: RefCell<Option<StoreInterrupt>> = const { RefCell::new(None) };
}

enum StoreInterrupt {
    Exception(BoxValue<Exception>),
    Jump(Error),
}

/// Turn a failed store callback into the error the spend flow sees.
///
/// A `StandardError` is the store failing. Anything else (`Thread#kill`,
/// `Timeout`, `throw`) is an interrupt that happened to land in the callback:
/// the spend flow still sees a failed store call, and [`take_store_interrupt`]
/// hands the original back to Ruby instead of a `RuntimeError` describing it.
fn store_error(method: &str, error: Error) -> anyhow::Error {
    let failure = anyhow::anyhow!("Ruby store#{method} failed: {error}");
    let interrupt = match error.error_type() {
        ErrorType::Exception(e) => {
            let ruby = Ruby::get_with(*e);
            (!e.is_kind_of(ruby.exception_standard_error()))
                .then(|| StoreInterrupt::Exception(BoxValue::new(*e)))
        }
        ErrorType::Jump(_) => Some(StoreInterrupt::Jump(error)),
        ErrorType::Error(..) => None,
    };
    if let Some(interrupt) = interrupt {
        // The first one wins: later callbacks of the same call may fail too.
        STORE_INTERRUPT.with(|slot| {
            slot.borrow_mut().get_or_insert(interrupt);
        });
    }
    failure
}

/// The interrupt a store callback caught on this thread, if any.
fn take_store_interrupt() -> Option<Error> {
    STORE_INTERRUPT
        .with(|slot| slot.borrow_mut().take())
        .map(|interrupt| match interrupt {
            StoreInterrupt::Exception(e) => Error::from(*e),
            StoreInterrupt::Jump(error) => error,
        })
}

/// A [`SpendStore`] that delegates to a Ruby object responding to
/// `save(id, json)`, `load(id) -> json|nil`, and `remove(id)`.
///
/// Two optional methods let a database-backed store make the token checks
/// atomic; without them the non-atomic defaults (`load`, compare, write) are
/// used:
///
/// - `remove_if(id, token) -> bool`: compare-and-delete, used to clear a
///   record the server definitively rejected
///   (`DELETE ... WHERE id = ? AND (token = ? OR token IS NULL)`).
/// - `save_if(id, json, token) -> bool`: compare-and-overwrite, used to mark a
///   record finalized (`UPDATE ... SET json = ? WHERE id = ? AND (token = ?
///   OR token IS NULL)`).
///
/// `save` must be durable before it returns.
///
/// The callbacks run on the calling Ruby thread, in the middle of a network
/// call that has released the GVL, so each one takes it back for its duration.
///
/// Uses [`Opaque`] so the Ruby value can be stored in a `Send + Sync` struct.
struct CallbackSpendStore {
    /// The Ruby object wrapped in `Opaque` for thread-safety.
    rb_store: Opaque<magnus::Value>,
}

impl CallbackSpendStore {
    fn new(rb_store: magnus::Value) -> Self {
        Self {
            rb_store: Opaque::from(rb_store),
        }
    }
}

impl SpendStore for CallbackSpendStore {
    fn save(&self, spend: &PendingSpend) -> anyhow::Result<()> {
        with_gvl(|| {
            let ruby = Ruby::get().expect("called from Ruby thread");
            let store = ruby.get_inner(self.rb_store);
            let json = serde_json::to_string(spend)?;
            let _: magnus::Value = store
                .funcall("save", (spend.id.as_str(), json.as_str()))
                .map_err(|e| store_error("save", e))?;
            Ok(())
        })
    }

    fn load(&self, id: &str) -> anyhow::Result<Option<PendingSpend>> {
        with_gvl(|| {
            let ruby = Ruby::get().expect("called from Ruby thread");
            let store = ruby.get_inner(self.rb_store);
            let result: Option<String> = store
                .funcall("load", (id,))
                .map_err(|e| store_error("load", e))?;
            match result {
                Some(json) => Ok(Some(serde_json::from_str(&json)?)),
                None => Ok(None),
            }
        })
    }

    fn remove(&self, id: &str) -> anyhow::Result<()> {
        with_gvl(|| {
            let ruby = Ruby::get().expect("called from Ruby thread");
            let store = ruby.get_inner(self.rb_store);
            let _: magnus::Value = store
                .funcall("remove", (id,))
                .map_err(|e| store_error("remove", e))?;
            Ok(())
        })
    }

    fn remove_if(&self, id: &str, token: &str) -> anyhow::Result<bool> {
        with_gvl(|| {
            let ruby = Ruby::get().expect("called from Ruby thread");
            let store = ruby.get_inner(self.rb_store);
            let supported: bool = store
                .funcall("respond_to?", ("remove_if",))
                .map_err(|e| store_error("respond_to?", e))?;
            if !supported {
                // Non-atomic fallback: load, compare token, remove.
                return match self.load(id)? {
                    Some(existing) if existing.token.is_empty() || existing.token == token => {
                        self.remove(id)?;
                        Ok(true)
                    }
                    _ => Ok(false),
                };
            }
            let removed: bool = store
                .funcall("remove_if", (id, token))
                .map_err(|e| store_error("remove_if", e))?;
            Ok(removed)
        })
    }

    fn save_if(&self, spend: &PendingSpend) -> anyhow::Result<bool> {
        with_gvl(|| {
            let ruby = Ruby::get().expect("called from Ruby thread");
            let store = ruby.get_inner(self.rb_store);
            let supported: bool = store
                .funcall("respond_to?", ("save_if",))
                .map_err(|e| store_error("respond_to?", e))?;
            if !supported {
                return match self.load(&spend.id)? {
                    Some(existing)
                        if existing.token.is_empty() || existing.token == spend.token =>
                    {
                        self.save(spend)?;
                        Ok(true)
                    }
                    _ => Ok(false),
                };
            }
            let json = serde_json::to_string(spend)?;
            let written: bool = store
                .funcall(
                    "save_if",
                    (spend.id.as_str(), json.as_str(), spend.token.as_str()),
                )
                .map_err(|e| store_error("save_if", e))?;
            Ok(written)
        })
    }
}

// --- Ruby wrappers ---

/// Ruby class: `ArkEscrow::Contract`
#[magnus::wrap(class = "ArkEscrow::Contract")]
struct RbContract {
    inner: EscrowContract,
}

impl RbContract {
    fn new(
        seller_pk: String,
        buyer_pk: String,
        arbiter_pk: String,
        server_pk: String,
        unilateral_exit_delay: u32,
        network: String,
    ) -> Result<Self, Error> {
        let opts = EscrowOptions {
            seller: parse_xonly(&seller_pk)?,
            buyer: parse_xonly(&buyer_pk)?,
            arbiter: parse_xonly(&arbiter_pk)?,
            server: parse_xonly(&server_pk)?,
            // The value comes from the Ark server as a raw BIP68 consensus
            // sequence (e.g. via `EscrowClient::unilateral_exit_delay`).
            // Reinterpret it directly as a `bitcoin::Sequence` instead of
            // re-applying the `parse_sequence_number` convention, which would
            // double-encode the seconds flag and silently change the delay.
            unilateral_exit_delay: bitcoin::Sequence::from_consensus(unilateral_exit_delay),
        };
        let net = parse_network(&network)?;
        let contract = EscrowContract::new(opts, net).map_err(to_magnus_err)?;
        Ok(Self { inner: contract })
    }

    fn address(&self) -> String {
        self.inner.address().to_string()
    }

    /// The contract's script pubkey, hex-encoded.
    ///
    /// Callers compare this with the script the server reports for a VTXO before treating that
    /// VTXO as escrow funds.
    fn script_pubkey(&self) -> String {
        self.inner.script_pubkey().to_hex_string()
    }
}

/// Replace the client with its connected clone, keeping the settings as they
/// are now: a setter may have run while the clone was connecting. Of two
/// concurrent connects the later one wins; both hold a live connection.
fn store_connected(
    inner: &Mutex<EscrowClient>,
    mut connected: EscrowClient,
) -> Result<(), std::sync::PoisonError<std::sync::MutexGuard<'_, EscrowClient>>> {
    let mut current = inner.lock()?;
    connected.set_timeout(current.timeout());
    connected.set_refresh_timeout(current.refresh_timeout());
    *current = connected;
    Ok(())
}

/// Ruby class: `ArkEscrow::Client`
///
/// Uses a persistent tokio runtime so the gRPC connection stays alive
/// across calls (a new runtime per call would invalidate the channel).
#[derive(magnus::TypedData)]
#[magnus(class = "ArkEscrow::Client", mark)]
struct RbClient {
    inner: Mutex<EscrowClient>,
    store: Box<dyn SpendStore + Send + Sync>,
    /// GC anchor for the Ruby store object held by [`CallbackSpendStore`].
    rb_store: Option<Opaque<Value>>,
    rt: Runtime,
}

impl magnus::DataTypeFunctions for RbClient {
    fn mark(&self, marker: &magnus::gc::Marker) {
        // `#[magnus::wrap]` derives an empty `mark`, which leaves the store
        // invisible to the GC: once the Ruby caller drops its reference the
        // object is collected (or moved by a compactor) while
        // `CallbackSpendStore` still holds its `VALUE`.
        if let Some(rb_store) = self.rb_store {
            marker.mark(rb_store);
        }
    }
}

impl RbClient {
    /// Create a client with file-based crash-recovery storage.
    ///
    /// - `url`: Arkade gRPC URL.
    /// - `store_dir`: directory for persisting pending spends.
    /// - `timeout_ms:` optional ordinary network-operation timeout in milliseconds.
    /// - `refresh_timeout_ms:` overall refresh deadline (default: 120_000ms).
    ///   A value of 0 disables the corresponding timeout.
    fn with_file_store(args: &[Value]) -> Result<Self, Error> {
        let args = scan_args::<(String, String), (), (), (), _, ()>(args)?;
        let (url, store_dir) = args.required;
        let kwargs = get_kwargs::<_, (), (Option<u64>, Option<u64>), ()>(
            args.keywords,
            &[],
            &["timeout_ms", "refresh_timeout_ms"],
        )?;
        let (timeout_ms, refresh_timeout_ms) = kwargs.optional;
        Self::with_file_store_inner(url, store_dir, timeout_ms, refresh_timeout_ms)
    }

    fn with_file_store_timeout(
        url: String,
        store_dir: String,
        timeout_ms: u64,
    ) -> Result<Self, Error> {
        Self::with_file_store_inner(url, store_dir, Some(timeout_ms), None)
    }

    fn with_file_store_inner(
        url: String,
        store_dir: String,
        timeout_ms: Option<u64>,
        refresh_timeout_ms: Option<u64>,
    ) -> Result<Self, Error> {
        let rt = Runtime::new().map_err(to_magnus_err)?;
        let store = FileSpendStore::new(&store_dir).map_err(to_magnus_err)?;
        let mut client = EscrowClient::new(&url);
        if let Some(timeout_ms) = timeout_ms {
            client.set_timeout(timeout_from_ms(timeout_ms));
        }
        if let Some(timeout_ms) = refresh_timeout_ms {
            client.set_refresh_timeout(timeout_from_ms(timeout_ms));
        }
        Ok(Self {
            inner: Mutex::new(client),
            store: Box::new(store),
            rb_store: None,
            rt,
        })
    }

    /// Create a client with a custom Ruby store object for crash recovery.
    ///
    /// Accepts `timeout_ms:` and `refresh_timeout_ms:` as with `with_file_store`.
    /// The refresh deadline defaults to 120_000ms; 0 disables it.
    ///
    /// The store object must respond to:
    /// - `save(id, json)` — persist a pending spend as JSON. It must be
    ///   committed when the call returns, whatever transaction the caller
    ///   has open: a store on a database uses a connection of its own, so
    ///   that a rollback of the caller does not take the record along.
    /// - `load(id) -> json|nil` — load a pending spend by ID.
    /// - `remove(id)` — delete a pending spend after finalization.
    ///
    /// For now, callers may also rely on this store to infer whether an
    /// offchain escrow spend is already pending for a given application-level
    /// ID. Long-term, Arkade should surface pending spend status for escrow
    /// VTXOs explicitly so callers do not need to approximate that via the
    /// local crash-recovery store.
    fn with_custom_store(args: &[Value]) -> Result<Self, Error> {
        let args = scan_args::<(String, Value), (), (), (), _, ()>(args)?;
        let (url, rb_store) = args.required;
        let kwargs = get_kwargs::<_, (), (Option<u64>, Option<u64>), ()>(
            args.keywords,
            &[],
            &["timeout_ms", "refresh_timeout_ms"],
        )?;
        let (timeout_ms, refresh_timeout_ms) = kwargs.optional;
        Self::with_custom_store_inner(url, rb_store, timeout_ms, refresh_timeout_ms)
    }

    fn with_custom_store_timeout(
        url: String,
        rb_store: magnus::Value,
        timeout_ms: u64,
    ) -> Result<Self, Error> {
        Self::with_custom_store_inner(url, rb_store, Some(timeout_ms), None)
    }

    fn with_custom_store_inner(
        url: String,
        rb_store: magnus::Value,
        timeout_ms: Option<u64>,
        refresh_timeout_ms: Option<u64>,
    ) -> Result<Self, Error> {
        let rt = Runtime::new().map_err(to_magnus_err)?;
        let store = CallbackSpendStore::new(rb_store);
        let mut client = EscrowClient::new(&url);
        if let Some(timeout_ms) = timeout_ms {
            client.set_timeout(timeout_from_ms(timeout_ms));
        }
        if let Some(timeout_ms) = refresh_timeout_ms {
            client.set_refresh_timeout(timeout_from_ms(timeout_ms));
        }
        Ok(Self {
            inner: Mutex::new(client),
            store: Box::new(store),
            rb_store: Some(Opaque::from(rb_store)),
            rt,
        })
    }

    fn set_timeout_ms(&self, timeout_ms: u64) -> Result<(), Error> {
        let mut client = self.inner.lock().map_err(to_magnus_err)?;
        client.set_timeout(timeout_from_ms(timeout_ms));
        Ok(())
    }

    fn set_refresh_timeout_ms(&self, timeout_ms: u64) -> Result<(), Error> {
        let mut client = self.inner.lock().map_err(to_magnus_err)?;
        client.set_refresh_timeout(timeout_from_ms(timeout_ms));
        Ok(())
    }

    /// Drive `future` on the runtime with the GVL released, so other Ruby
    /// threads keep running while this one waits on the network.
    ///
    /// An interrupt caught in a store callback takes precedence over the
    /// result, like one delivered when the GVL is taken back.
    fn block_on<F: Future>(&self, future: F) -> Result<F::Output, Error> {
        let output = without_gvl(|| self.rt.block_on(future));
        match take_store_interrupt() {
            Some(interrupt) => Err(interrupt),
            None => output,
        }
    }

    fn connect(&self) -> Result<(), Error> {
        // Connect a clone and store it back: holding the lock across the
        // call would deadlock against a thread that waits for the lock with
        // the GVL held while this one waits for the GVL to return.
        let mut client = self.inner.lock().map_err(to_magnus_err)?.clone();
        self.block_on(client.connect())?.map_err(to_magnus_err)?;
        store_connected(&self.inner, client).map_err(to_magnus_err)
    }

    fn server_pk(&self) -> Result<String, Error> {
        let client = self.inner.lock().map_err(to_magnus_err)?;
        let info = client.server_info().map_err(to_magnus_err)?;
        Ok(bitcoin::hex::DisplayHex::to_lower_hex_string(
            &info.signer_pk.x_only_public_key().0.serialize(),
        ))
    }

    fn unilateral_exit_delay(&self) -> Result<u32, Error> {
        let client = self.inner.lock().map_err(to_magnus_err)?;
        let info = client.server_info().map_err(to_magnus_err)?;
        Ok(info.unilateral_exit_delay.to_consensus_u32())
    }

    /// Find the first spendable escrow VTXO. Returns [outpoint_str, amount_sats] or nil.
    ///
    /// If the escrow address was funded more than once, use
    /// `find_spendable_escrow_vtxos` or `build_release_for_outpoint` to choose
    /// a specific VTXO.
    fn find_escrow_vtxo(&self, contract: &RbContract) -> Result<Option<(String, u64)>, Error> {
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();
        let vtxo = self
            .block_on(client.find_escrow_vtxo(&contract.inner))?
            .map_err(to_magnus_err)?;
        Ok(vtxo.map(|v| (v.outpoint.to_string(), v.amount.to_sat())))
    }

    /// Find all spendable offchain escrow VTXOs.
    ///
    /// Returns `[[outpoint, amount_sats], ...]`.
    fn find_spendable_escrow_vtxos(
        &self,
        contract: &RbContract,
    ) -> Result<Vec<(String, u64)>, Error> {
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();
        let vtxos = self
            .block_on(client.find_spendable_escrow_vtxos(&contract.inner))?
            .map_err(to_magnus_err)?;
        Ok(vtxos
            .iter()
            .map(|v| (v.outpoint.to_string(), v.amount.to_sat()))
            .collect())
    }

    /// Find all unspent escrow VTXOs with status metadata for caller-side selection.
    ///
    /// Returns `[[outpoint, amount_sats, created_at, expires_at, spendable_offchain, recoverable,
    /// is_swept, script_hex, commitment_txids, is_preconfirmed], ...]`.
    ///
    /// Only VTXOs paying one of the escrow's scripts are listed. `commitment_txids` and
    /// `is_preconfirmed` are the server's claims about the VTXO, not verified facts:
    /// `commitment_txids` is a lead for `verify_escrow_vtxo`, which checks it against Bitcoin.
    #[allow(clippy::type_complexity)]
    fn find_escrow_vtxo_statuses(
        &self,
        contract: &RbContract,
    ) -> Result<
        Vec<(
            String,
            u64,
            i64,
            i64,
            bool,
            bool,
            bool,
            String,
            Vec<String>,
            bool,
        )>,
        Error,
    > {
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();
        let statuses = self
            .block_on(client.find_escrow_vtxo_statuses(&contract.inner))?
            .map_err(to_magnus_err)?;
        Ok(statuses
            .iter()
            .map(|v| {
                (
                    v.outpoint.to_string(),
                    v.amount.to_sat(),
                    v.created_at,
                    v.expires_at,
                    v.spendable_offchain,
                    v.recoverable,
                    v.is_swept,
                    v.script.to_hex_string(),
                    v.commitment_txids.iter().map(ToString::to_string).collect(),
                    v.is_preconfirmed,
                )
            })
            .collect())
    }

    /// Check that the escrow VTXO at `escrow_outpoint` descends, through signed virtual
    /// transactions, from outputs Bitcoin has.
    ///
    /// `amount_sats` is the amount the caller read for this VTXO from
    /// `find_escrow_vtxo_statuses`; verification fails unless the VTXO is worth exactly that.
    /// `l1_outputs` is `[[txid, vout, address, amount_sats, spent_by], ...]`: outputs of the
    /// VTXO's commitment transactions as read from Bitcoin, not from Arkade, `spent_by` being the
    /// txid of the confirmed transaction spending the output, or nil while it is unspent.
    /// `height` and `median_time_past` are those of the Bitcoin chain tip.
    ///
    /// Raises when the VTXO cannot be traced to those outputs, when Bitcoin would not take a
    /// transaction of its path now, or when an output the path needs was spent by anything but
    /// the path itself. Once a transaction of the path is on Bitcoin, its outputs have to be
    /// passed in as well; the error names the ones missing.
    ///
    /// Returns `[anchors, spends, sweep_delays]`. `anchors` are the Bitcoin outputs (`"txid:vout"`) the VTXO
    /// stands on; the caller requires confirmations on those. `spends` is
    /// `[[outpoint, spender_txid], ...]` for every output on the VTXO's path, anchors included.
    /// `sweep_delays` is `[[anchor, delay], ...]`: the BIP68 sequence number after which the
    /// operator alone may sweep the anchor, for each anchor whose script proves it. An anchor
    /// missing there has no proven delay.
    #[allow(clippy::type_complexity)]
    fn verify_escrow_vtxo(
        &self,
        contract: &RbContract,
        escrow_outpoint: String,
        amount_sats: u64,
        l1_outputs: Vec<(String, u32, String, u64, Option<String>)>,
        height: u32,
        median_time_past: u32,
    ) -> Result<(Vec<String>, Vec<(String, String)>, Vec<(String, u32)>), Error> {
        let outpoint: OutPoint = escrow_outpoint.parse().map_err(to_magnus_err)?;
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();
        let network = client.server_info().map_err(to_magnus_err)?.network;

        let outputs = l1_outputs
            .into_iter()
            .map(|(txid, vout, address, amount_sats, spent_by)| {
                let txid: Txid = txid.parse().map_err(to_magnus_err)?;
                let script_pubkey = address
                    .parse::<Address<NetworkUnchecked>>()
                    .map_err(to_magnus_err)?
                    .require_network(network)
                    .map_err(to_magnus_err)?
                    .script_pubkey();
                let txout = TxOut {
                    value: Amount::from_sat(amount_sats),
                    script_pubkey,
                };
                let spent_by = spent_by
                    .map(|txid| txid.parse::<Txid>())
                    .transpose()
                    .map_err(to_magnus_err)?;
                Ok((OutPoint::new(txid, vout), L1Output { txout, spent_by }))
            })
            .collect::<Result<HashMap<_, _>, Error>>()?;

        let path = self
            .block_on(client.verify_escrow_vtxo(
                &contract.inner,
                outpoint,
                Amount::from_sat(amount_sats),
                &BitcoinView {
                    outputs,
                    height,
                    median_time_past,
                },
            ))?
            .map_err(to_magnus_err)?;

        Ok((
            path.anchors.iter().map(ToString::to_string).collect(),
            path.spends
                .iter()
                .map(|(outpoint, spender)| (outpoint.to_string(), spender.to_string()))
                .collect(),
            path.sweep_delays
                .iter()
                .map(|(anchor, delay)| (anchor.to_string(), delay.to_consensus_u32()))
                .collect(),
        ))
    }

    /// Find all unspent escrow VTXOs and check recoverability.
    ///
    /// Returns `[vtxos_array, any_recoverable]` where vtxos_array is
    /// `[[outpoint, amount_sats, is_swept], ...]`.
    ///
    /// Note: this only reflects Arkade-visible VTXO state today. Pending
    /// offchain spend status is currently inferred separately from the local
    /// [`SpendStore`] until Arkade surfaces that status explicitly.
    #[allow(clippy::type_complexity)]
    fn find_refresh_vtxos(
        &self,
        contract: &RbContract,
    ) -> Result<(Vec<(String, u64, bool)>, bool), Error> {
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();
        let (vtxos, any_recoverable) = self
            .block_on(client.find_refresh_vtxos(&contract.inner))?
            .map_err(to_magnus_err)?;
        let vtxo_data: Vec<(String, u64, bool)> = vtxos
            .iter()
            .map(|v| (v.outpoint.to_string(), v.amount.to_sat(), v.is_swept))
            .collect();
        Ok((vtxo_data, any_recoverable))
    }

    /// Find all unspent escrow VTXOs and check recoverability.
    #[allow(clippy::type_complexity)]
    #[allow(deprecated)]
    fn find_escrow_vtxos(
        &self,
        contract: &RbContract,
    ) -> Result<(Vec<(String, u64, bool)>, bool), Error> {
        self.find_refresh_vtxos(contract)
    }

    /// Get escrow VTXO status for control-flow decisions.
    ///
    /// Returns `[pending_offchain, vtxos_array, any_recoverable]` where:
    /// - `pending_offchain` is true if the local [`SpendStore`] has a pending
    ///   offchain spend for `id`
    /// - `vtxos_array` is `[[outpoint, amount_sats, is_swept], ...]`
    /// - `any_recoverable` indicates whether any escrow VTXO has entered the
    ///   recoverable path
    ///
    /// For now, `pending_offchain` is inferred from the local spend store.
    /// Once Arkade exposes pending spend status explicitly for escrow VTXOs,
    /// this method should source that signal from Arkade instead.
    #[allow(clippy::type_complexity)]
    #[allow(deprecated)]
    fn get_escrow_vtxo_status(
        &self,
        id: String,
        contract: &RbContract,
    ) -> Result<(bool, Vec<(String, u64, bool)>, bool), Error> {
        let pending_offchain = self
            .store
            .load(&id)
            .map_err(|e| take_store_interrupt().unwrap_or_else(|| to_magnus_err(e)))?
            .is_some_and(|p| p.stage != SpendStage::Finalized);
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();
        let (vtxos, any_recoverable) = self
            .block_on(client.find_refresh_vtxos(&contract.inner))?
            .map_err(to_magnus_err)?;
        let vtxo_data: Vec<(String, u64, bool)> = vtxos
            .iter()
            .map(|v| (v.outpoint.to_string(), v.amount.to_sat(), v.is_swept))
            .collect();
        Ok((pending_offchain, vtxo_data, any_recoverable))
    }

    /// Quote a release without building PSBTs.
    ///
    /// Returns `[buyer_amount_sats, effective_fee_outputs, discarded_fee_outputs]`
    /// where each fee-output array contains `[address, amount_sats]` tuples.
    #[allow(clippy::type_complexity)]
    fn quote_release(
        &self,
        escrow_amount_sats: u64,
        fee_outputs: Vec<(String, u64)>,
        use_delegate: bool,
    ) -> Result<(u64, Vec<(String, u64)>, Vec<(String, u64)>), Error> {
        if use_delegate {
            warn_deprecated(
                "ArkEscrow: quote_release(..., use_delegate: true) is legacy; refresh first, then quote/build the normal offchain release",
            );
        }
        let info = {
            let client = self.inner.lock().map_err(to_magnus_err)?;
            client.server_info().map_err(to_magnus_err)?
        };
        let fee_outputs = parse_fee_outputs(fee_outputs)?;
        let release_plan = plan_release(
            Amount::from_sat(escrow_amount_sats),
            &fee_outputs,
            if use_delegate {
                ReleaseMode::Delegate
            } else {
                ReleaseMode::Offchain
            },
            info.dust,
        )
        .map_err(to_magnus_err)?;

        let effective_fee_outputs = release_plan
            .effective_fee_outputs
            .iter()
            .map(|o| (o.address.to_string(), o.amount.to_sat()))
            .collect();
        let discarded_fee_outputs = release_plan
            .discarded_fee_outputs
            .iter()
            .map(|o| (o.address.to_string(), o.amount.to_sat()))
            .collect();

        Ok((
            release_plan.buyer_amount.to_sat(),
            effective_fee_outputs,
            discarded_fee_outputs,
        ))
    }

    /// Prepare unsigned refresh PSBTs.
    ///
    /// Returns `[intent_proof_b64, intent_message_json, forfeit_psbts_b64[], cosigner_pk_hex]`.
    /// Prepare unsigned refresh PSBTs.
    ///
    /// Returns `[intent_proof_b64, intent_message_json, forfeit_b64s,
    /// cosigner_pk_hex, delete_proof_b64, delete_message_json]`. The last two
    /// are the unsigned `delete` intent proof over the same inputs and its
    /// message (which carries the proof's expiry, 24 h). Sign the proof with
    /// the same keys (`ArkEscrow.sign_refresh(..., delete_proof_b64)`) and
    /// pass both to `refresh_escrow` so a stale intent from an earlier
    /// attempt is cleared automatically and a failed ceremony withdraws its
    /// own intent. Callers destructuring four values keep working and simply
    /// get no cleanup.
    #[allow(clippy::type_complexity)]
    fn prepare_refresh(
        &self,
        contract: &RbContract,
        vtxos_data: Vec<(String, u64, bool)>,
        signer_set: String,
        cosigner_sk_hex: String,
    ) -> Result<
        (
            String,
            String,
            Vec<String>,
            String,
            Option<String>,
            Option<String>,
        ),
        Error,
    > {
        let vtxos: Vec<RefreshVtxo> = vtxos_data
            .into_iter()
            .map(|(outpoint_str, amount_sats, is_swept)| {
                let outpoint: bitcoin::OutPoint = outpoint_str.parse().map_err(to_magnus_err)?;
                Ok(RefreshVtxo {
                    outpoint,
                    amount: Amount::from_sat(amount_sats),
                    is_swept,
                })
            })
            .collect::<Result<_, Error>>()?;

        let signer_set = parse_signer_set(&signer_set)?;
        let cosigner_kp = parse_secret_key(&cosigner_sk_hex)?;
        let cosigner_pk = cosigner_kp.public_key();
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();

        let refresh = self
            .block_on(client.prepare_refresh(&contract.inner, &vtxos, signer_set, cosigner_pk))?
            .map_err(to_magnus_err)?;

        let intent_proof_b64 = psbt_to_base64(&refresh.intent.proof);
        let intent_message_json = refresh.intent.serialize_message().map_err(to_magnus_err)?;
        let forfeit_psbts_b64: Vec<String> =
            refresh.forfeit_psbts.iter().map(psbt_to_base64).collect();
        let cosigner_pk_hex =
            bitcoin::hex::DisplayHex::to_lower_hex_string(&refresh.refresh_cosigner_pk.serialize());

        let delete_proof_b64 = refresh
            .delete_intent
            .as_ref()
            .map(|intent| psbt_to_base64(&intent.proof));
        let delete_message_json = refresh
            .delete_intent
            .as_ref()
            .map(|intent| intent.serialize_message().map_err(to_magnus_err))
            .transpose()?;

        Ok((
            intent_proof_b64,
            intent_message_json,
            forfeit_psbts_b64,
            cosigner_pk_hex,
            delete_proof_b64,
            delete_message_json,
        ))
    }

    /// Refresh the escrow contract. Blocks until the batch ceremony completes.
    ///
    /// Takes the fully-signed refresh PSBTs and returns the commitment
    /// transaction ID (hex string).
    /// `refresh_escrow(intent_proof_b64, intent_message_json, forfeit_b64s,
    /// cosigner_sk_hex, signed_delete_proof_b64 = nil, delete_message_json = nil)`.
    fn refresh_escrow(&self, args: &[Value]) -> Result<String, Error> {
        let args = scan_args::<
            (String, String, Vec<String>, String),
            (Option<Option<String>>, Option<Option<String>>),
            (),
            (),
            (),
            (),
        >(args)?;
        let (intent_proof_b64, intent_message_json, forfeit_psbts_b64, cosigner_sk_hex) =
            args.required;
        let (delete_proof_b64, delete_message_json) = args.optional;
        let delete_intent =
            parse_delete_intent(delete_proof_b64.flatten(), delete_message_json.flatten())?;
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();

        let intent_proof = psbt_from_base64(&intent_proof_b64)?;
        let intent_message: ark_core::intent::IntentMessage =
            serde_json::from_str(&intent_message_json).map_err(to_magnus_err)?;
        let forfeit_psbts: Vec<Psbt> = forfeit_psbts_b64
            .iter()
            .map(|b| psbt_from_base64(b))
            .collect::<Result<_, _>>()?;

        let cosigner_kp = parse_secret_key(&cosigner_sk_hex)?;

        let refresh = RefreshIntent {
            intent: ark_core::intent::Intent::new(intent_proof, intent_message),
            forfeit_psbts,
            refresh_cosigner_pk: cosigner_kp.public_key(),
            delete_intent,
        };

        let txid = self
            .block_on(client.refresh_escrow(refresh, cosigner_kp))?
            .map_err(to_magnus_err)?;

        Ok(txid.to_string())
    }

    /// Delete queued intents spending the inputs of a signed `delete` proof
    /// (from `prepare_refresh`, signed via `sign_refresh`). Succeeds when
    /// nothing is queued. For operator use after a refresh that could not
    /// clean up after itself.
    fn delete_refresh_intent(
        &self,
        delete_proof_b64: String,
        delete_message_json: String,
    ) -> Result<bool, Error> {
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();
        let intent = parse_delete_intent(Some(delete_proof_b64), Some(delete_message_json))?
            .expect("both parts given");
        self.block_on(client.delete_refresh_intent(intent))?
            .map_err(to_magnus_err)
    }

    /// Execute delegate settlement. Blocks until the batch ceremony completes.
    ///
    /// Deprecated: use `refresh_escrow` for recoverable escrow VTXOs, then the
    /// normal offchain signer-set flow.
    ///
    /// Takes the fully-signed delegate PSBTs and runs the Arkade batch.
    /// Returns the commitment transaction ID (hex string).
    #[allow(deprecated)]
    fn settle_delegate(
        &self,
        intent_proof_b64: String,
        intent_message_json: String,
        forfeit_psbts_b64: Vec<String>,
        cosigner_sk_hex: String,
    ) -> Result<String, Error> {
        warn_deprecated(
            "ArkEscrow: settle_delegate is deprecated; use refresh_escrow for recoverable escrow VTXOs",
        );
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();

        let intent_proof = psbt_from_base64(&intent_proof_b64)?;
        let intent_message: ark_core::intent::IntentMessage =
            serde_json::from_str(&intent_message_json).map_err(to_magnus_err)?;
        let forfeit_psbts: Vec<Psbt> = forfeit_psbts_b64
            .iter()
            .map(|b| psbt_from_base64(b))
            .collect::<Result<_, _>>()?;

        let cosigner_kp = parse_secret_key(&cosigner_sk_hex)?;

        let delegate = ark_core::batch::Delegate {
            intent: ark_core::intent::Intent::new(intent_proof, intent_message),
            forfeit_psbts,
            delegate_cosigner_pk: cosigner_kp.public_key(),
        };

        let txid = self
            .block_on(client.settle_delegate(delegate, cosigner_kp))?
            .map_err(to_magnus_err)?;

        Ok(txid.to_string())
    }

    /// Build a release transaction. Returns the ark_tx PSBT (base64) and
    /// checkpoint PSBTs (array of base64).
    fn build_release(
        &self,
        contract: &RbContract,
        escrow_outpoint: String,
        _escrow_amount_sats: u64,
        buyer_dest_address: String,
        fee_outputs: Vec<(String, u64)>,
        signer_set: String,
    ) -> Result<(String, Vec<String>), Error> {
        let outpoint: bitcoin::OutPoint = escrow_outpoint.parse().map_err(to_magnus_err)?;
        let buyer_dest: ark_core::ArkAddress = buyer_dest_address.parse().map_err(to_magnus_err)?;
        let fee_outputs = parse_fee_outputs(fee_outputs)?;
        let signer_set = parse_signer_set(&signer_set)?;
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();

        let release = self
            .block_on(client.build_release_for_outpoint(
                &contract.inner,
                outpoint,
                &buyer_dest,
                &fee_outputs,
                signer_set,
            ))?
            .map_err(to_magnus_err)?;

        let ark_tx_b64 = psbt_to_base64(&release.ark_tx);
        let checkpoints_b64: Vec<String> =
            release.checkpoint_txs.iter().map(psbt_to_base64).collect();

        Ok((ark_tx_b64, checkpoints_b64))
    }

    /// Build a release transaction for a specific spendable VTXO outpoint.
    ///
    /// Returns the ark_tx PSBT (base64) and checkpoint PSBTs (array of base64).
    /// The VTXO amount is loaded from Arkade.
    fn build_release_for_outpoint(
        &self,
        contract: &RbContract,
        escrow_outpoint: String,
        buyer_dest_address: String,
        fee_outputs: Vec<(String, u64)>,
        signer_set: String,
    ) -> Result<(String, Vec<String>), Error> {
        let outpoint: OutPoint = escrow_outpoint.parse().map_err(to_magnus_err)?;
        let buyer_dest: ark_core::ArkAddress = buyer_dest_address.parse().map_err(to_magnus_err)?;
        let fee_outputs = parse_fee_outputs(fee_outputs)?;
        let signer_set = parse_signer_set(&signer_set)?;
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();

        let release = self
            .block_on(client.build_release_for_outpoint(
                &contract.inner,
                outpoint,
                &buyer_dest,
                &fee_outputs,
                signer_set,
            ))?
            .map_err(to_magnus_err)?;

        let ark_tx_b64 = psbt_to_base64(&release.ark_tx);
        let checkpoints_b64: Vec<String> =
            release.checkpoint_txs.iter().map(psbt_to_base64).collect();

        Ok((ark_tx_b64, checkpoints_b64))
    }

    /// Build a refund transaction. Returns the ark_tx PSBT (base64) and
    /// checkpoint PSBTs (array of base64).
    fn build_refund(
        &self,
        contract: &RbContract,
        escrow_outpoint: String,
        _escrow_amount_sats: u64,
        seller_dest_address: String,
        signer_set: String,
    ) -> Result<(String, Vec<String>), Error> {
        let outpoint: bitcoin::OutPoint = escrow_outpoint.parse().map_err(to_magnus_err)?;
        let seller_dest: ark_core::ArkAddress =
            seller_dest_address.parse().map_err(to_magnus_err)?;
        let signer_set = parse_signer_set(&signer_set)?;
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();

        let refund = self
            .block_on(client.build_refund_for_outpoint(
                &contract.inner,
                outpoint,
                &seller_dest,
                signer_set,
            ))?
            .map_err(to_magnus_err)?;

        let ark_tx_b64 = psbt_to_base64(&refund.ark_tx);
        let checkpoints_b64: Vec<String> =
            refund.checkpoint_txs.iter().map(psbt_to_base64).collect();

        Ok((ark_tx_b64, checkpoints_b64))
    }

    /// Build a refund transaction for a specific spendable VTXO outpoint.
    ///
    /// Returns the ark_tx PSBT (base64) and checkpoint PSBTs (array of base64).
    /// The VTXO amount is loaded from Arkade.
    fn build_refund_for_outpoint(
        &self,
        contract: &RbContract,
        escrow_outpoint: String,
        seller_dest_address: String,
        signer_set: String,
    ) -> Result<(String, Vec<String>), Error> {
        let outpoint: OutPoint = escrow_outpoint.parse().map_err(to_magnus_err)?;
        let seller_dest: ark_core::ArkAddress =
            seller_dest_address.parse().map_err(to_magnus_err)?;
        let signer_set = parse_signer_set(&signer_set)?;
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();

        let refund = self
            .block_on(client.build_refund_for_outpoint(
                &contract.inner,
                outpoint,
                &seller_dest,
                signer_set,
            ))?
            .map_err(to_magnus_err)?;

        let ark_tx_b64 = psbt_to_base64(&refund.ark_tx);
        let checkpoints_b64: Vec<String> =
            refund.checkpoint_txs.iter().map(psbt_to_base64).collect();

        Ok((ark_tx_b64, checkpoints_b64))
    }

    /// Spend an escrow VTXO offchain with crash recovery.
    ///
    /// Uses Arkade's one-shot submit (the server finalizes within `submit`),
    /// with a persistence guard. A separate `finalize` is only sent when the
    /// server accepted the spend without finalizing it.
    ///
    /// - `id` — unique identifier for deduplication (e.g. trade ID).
    /// - `merged_ark_tx_b64` — ark_tx PSBT with all non-server sigs merged.
    /// - `unsigned_checkpoint_txs_b64` — raw unsigned checkpoint PSBTs.
    /// - `party_signed_checkpoints_b64` — array of arrays: each inner array is
    ///   one party's signed checkpoint PSBTs (base64).
    ///
    /// Returns the Arkade transaction ID (hex string).
    fn spend_escrow_offchain(
        &self,
        id: String,
        merged_ark_tx_b64: String,
        unsigned_checkpoint_txs_b64: Vec<String>,
        party_signed_checkpoints_b64: Vec<Vec<String>>,
    ) -> Result<String, Error> {
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();

        let merged_ark_tx = psbt_from_base64(&merged_ark_tx_b64)?;
        let unsigned_checkpoints: Vec<Psbt> = unsigned_checkpoint_txs_b64
            .iter()
            .map(|b| psbt_from_base64(b))
            .collect::<Result<_, _>>()?;

        let party_checkpoints: Vec<Vec<Psbt>> = party_signed_checkpoints_b64
            .iter()
            .map(|party| {
                party
                    .iter()
                    .map(|b| psbt_from_base64(b))
                    .collect::<Result<_, _>>()
            })
            .collect::<Result<_, _>>()?;

        let party_refs: Vec<&[Psbt]> = party_checkpoints.iter().map(|v| v.as_slice()).collect();

        let txid = self
            .block_on(client.spend_escrow_offchain(
                &*self.store,
                &id,
                merged_ark_tx,
                unsigned_checkpoints,
                &party_refs,
            ))?
            .map_err(to_magnus_err)?;

        Ok(txid.to_string())
    }

    /// Resume a recorded offchain spend by `id` without re-supplying the
    /// transaction data.
    ///
    /// Returns the Arkade transaction ID (hex string) once finalized, or
    /// `nil` if the store holds no record for `id`.
    fn resume_pending_spend(&self, id: String) -> Result<Option<String>, Error> {
        let client = self.inner.lock().map_err(to_magnus_err)?.clone();
        let txid = self
            .block_on(client.resume_pending_spend(&*self.store, &id))?
            .map_err(to_magnus_err)?;
        Ok(txid.map(|t| t.to_string()))
    }
}

// --- Signing helpers (stateless, exposed as module functions) ---

fn rb_sign_ark_tx(psbt_b64: String, secret_key_hex: String) -> Result<String, Error> {
    let mut psbt = psbt_from_base64(&psbt_b64)?;
    let kp = parse_secret_key(&secret_key_hex)?;
    spend::sign_ark_tx(&mut psbt, &kp).map_err(to_magnus_err)?;
    Ok(psbt_to_base64(&psbt))
}

fn rb_sign_checkpoint(psbt_b64: String, secret_key_hex: String) -> Result<String, Error> {
    let mut psbt = psbt_from_base64(&psbt_b64)?;
    let kp = parse_secret_key(&secret_key_hex)?;
    spend::sign_checkpoint(&mut psbt, &kp).map_err(to_magnus_err)?;
    Ok(psbt_to_base64(&psbt))
}

/// Sign refresh PSBTs (intent + forfeits) with a single keypair.
/// Takes and returns: (intent_proof_b64, forfeit_psbts_b64[])
/// `sign_refresh(intent_proof_b64, forfeit_b64s, secret_key_hex,
/// delete_proof_b64 = nil)`.
///
/// Returns `[signed_intent_b64, signed_forfeit_b64s]`, plus
/// `signed_delete_proof_b64` as a third element when a delete proof was
/// given.
fn rb_sign_refresh(args: &[Value]) -> Result<Value, Error> {
    let ruby = Ruby::get().expect("called from Ruby thread");
    let args = scan_args::<(String, Vec<String>, String), (Option<Option<String>>,), (), (), (), ()>(
        args,
    )?;
    let (intent_proof_b64, forfeit_psbts_b64, secret_key_hex) = args.required;
    let (delete_proof_b64,) = args.optional;
    let (intent_b64, forfeits_b64) =
        sign_intent_and_forfeits(intent_proof_b64, forfeit_psbts_b64, secret_key_hex.clone())?;
    match delete_proof_b64.flatten() {
        None => Ok(ruby.into_value((intent_b64, forfeits_b64))),
        Some(delete_b64) => {
            let mut proof = psbt_from_base64(&delete_b64)?;
            let kp = parse_secret_key(&secret_key_hex)?;
            ark_escrow::refresh::sign_delete_intent_proof(&mut proof, &kp)
                .map_err(to_magnus_err)?;
            Ok(ruby.into_value((intent_b64, forfeits_b64, psbt_to_base64(&proof))))
        }
    }
}

/// Sign delegate PSBTs (intent + forfeits) with a single keypair.
/// Takes and returns: (intent_proof_b64, forfeit_psbts_b64[])
fn rb_sign_delegate(
    intent_proof_b64: String,
    forfeit_psbts_b64: Vec<String>,
    secret_key_hex: String,
) -> Result<(String, Vec<String>), Error> {
    warn_deprecated("ArkEscrow: sign_delegate is deprecated; use sign_refresh");
    sign_intent_and_forfeits(intent_proof_b64, forfeit_psbts_b64, secret_key_hex)
}

fn sign_intent_and_forfeits(
    intent_proof_b64: String,
    forfeit_psbts_b64: Vec<String>,
    secret_key_hex: String,
) -> Result<(String, Vec<String>), Error> {
    let intent_proof = psbt_from_base64(&intent_proof_b64)?;
    let kp = parse_secret_key(&secret_key_hex)?;
    let secp = Secp256k1::new();
    let xonly = kp.x_only_public_key().0;

    let mut signed_intent = intent_proof;
    let mut forfeit_psbts: Vec<Psbt> = forfeit_psbts_b64
        .iter()
        .map(|b| psbt_from_base64(b))
        .collect::<Result<_, _>>()?;

    // sign_delegate_psbts handles both intent (SIGHASH_ALL) and
    // forfeit (SIGHASH_ALL|ANYONECANPAY) inputs correctly.
    ark_core::batch::sign_delegate_psbts(
        |_,
         msg: secp256k1::Message|
         -> Result<
            Vec<(bitcoin::secp256k1::schnorr::Signature, XOnlyPublicKey)>,
            ark_core::Error,
        > {
            let sig = secp.sign_schnorr_no_aux_rand(&msg, &kp);
            Ok(vec![(sig, xonly)])
        },
        &mut signed_intent,
        &mut forfeit_psbts,
    )
    .map_err(to_magnus_err)?;

    let intent_b64 = psbt_to_base64(&signed_intent);
    let forfeits_b64: Vec<String> = forfeit_psbts.iter().map(psbt_to_base64).collect();
    Ok((intent_b64, forfeits_b64))
}

/// Both parts or neither; the message carries the proof's expiry and must
/// travel with it.
fn parse_delete_intent(
    proof_b64: Option<String>,
    message_json: Option<String>,
) -> Result<Option<ark_core::intent::Intent>, Error> {
    match (proof_b64, message_json) {
        (None, None) => Ok(None),
        (Some(proof), Some(message)) => {
            let message: ark_core::intent::IntentMessage =
                serde_json::from_str(&message).map_err(to_magnus_err)?;
            if !matches!(message, ark_core::intent::IntentMessage::Delete { .. }) {
                return Err(to_magnus_err("delete_message_json is not a delete message"));
            }
            Ok(Some(ark_core::intent::Intent::new(
                psbt_from_base64(&proof)?,
                message,
            )))
        }
        _ => Err(to_magnus_err(
            "delete proof and delete message must be given together",
        )),
    }
}

fn rb_merge_sigs(base_b64: String, other_b64: String) -> Result<String, Error> {
    let mut base = psbt_from_base64(&base_b64)?;
    let other = psbt_from_base64(&other_b64)?;
    spend::merge_ark_tx_sigs(&mut base, &other).map_err(to_magnus_err)?;
    Ok(psbt_to_base64(&base))
}

// --- Init ---

#[magnus::init]
fn init(ruby: &Ruby) -> Result<(), Error> {
    // Init tracing so Rust logs are visible. Controlled by RUST_LOG env var.
    // e.g. RUST_LOG=ark_escrow=debug,ark_escrow_ruby=debug
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ark_escrow=info,ark_escrow_ruby=info".into()),
        )
        .with_writer(std::io::stderr)
        .try_init()
        .ok();

    let module = ruby.define_module("ArkEscrow")?;

    let contract_class = module.define_class("Contract", ruby.class_object())?;
    contract_class.define_singleton_method("new", function!(RbContract::new, 6))?;
    contract_class.define_method("address", method!(RbContract::address, 0))?;
    contract_class.define_method("script_pubkey", method!(RbContract::script_pubkey, 0))?;

    let client_class = module.define_class("Client", ruby.class_object())?;
    client_class
        .define_singleton_method("with_file_store", function!(RbClient::with_file_store, -1))?;
    client_class.define_singleton_method(
        "with_file_store_timeout",
        function!(RbClient::with_file_store_timeout, 3),
    )?;
    client_class.define_singleton_method(
        "with_custom_store",
        function!(RbClient::with_custom_store, -1),
    )?;
    client_class.define_singleton_method(
        "with_custom_store_timeout",
        function!(RbClient::with_custom_store_timeout, 3),
    )?;
    client_class.define_method("set_timeout_ms", method!(RbClient::set_timeout_ms, 1))?;
    client_class.define_method(
        "set_refresh_timeout_ms",
        method!(RbClient::set_refresh_timeout_ms, 1),
    )?;
    client_class.define_method("connect", method!(RbClient::connect, 0))?;
    client_class.define_method("server_pk", method!(RbClient::server_pk, 0))?;
    client_class.define_method(
        "unilateral_exit_delay",
        method!(RbClient::unilateral_exit_delay, 0),
    )?;
    client_class.define_method("find_escrow_vtxo", method!(RbClient::find_escrow_vtxo, 1))?;
    client_class.define_method(
        "find_spendable_escrow_vtxos",
        method!(RbClient::find_spendable_escrow_vtxos, 1),
    )?;
    client_class.define_method(
        "find_escrow_vtxo_statuses",
        method!(RbClient::find_escrow_vtxo_statuses, 1),
    )?;
    client_class.define_method(
        "verify_escrow_vtxo",
        method!(RbClient::verify_escrow_vtxo, 6),
    )?;
    client_class.define_method(
        "find_refresh_vtxos",
        method!(RbClient::find_refresh_vtxos, 1),
    )?;
    client_class.define_method("find_escrow_vtxos", method!(RbClient::find_escrow_vtxos, 1))?;
    client_class.define_method(
        "get_escrow_vtxo_status",
        method!(RbClient::get_escrow_vtxo_status, 2),
    )?;
    client_class.define_method("quote_release", method!(RbClient::quote_release, 3))?;
    client_class.define_method("build_release", method!(RbClient::build_release, 6))?;
    client_class.define_method(
        "build_release_for_outpoint",
        method!(RbClient::build_release_for_outpoint, 5),
    )?;
    client_class.define_method("build_refund", method!(RbClient::build_refund, 5))?;
    client_class.define_method(
        "build_refund_for_outpoint",
        method!(RbClient::build_refund_for_outpoint, 4),
    )?;
    client_class.define_method(
        "spend_escrow_offchain",
        method!(RbClient::spend_escrow_offchain, 4),
    )?;
    client_class.define_method(
        "resume_pending_spend",
        method!(RbClient::resume_pending_spend, 1),
    )?;
    client_class.define_method("prepare_refresh", method!(RbClient::prepare_refresh, 4))?;
    client_class.define_method("refresh_escrow", method!(RbClient::refresh_escrow, -1))?;
    client_class.define_method(
        "delete_refresh_intent",
        method!(RbClient::delete_refresh_intent, 2),
    )?;
    client_class.define_method("settle_delegate", method!(RbClient::settle_delegate, 4))?;

    module.define_module_function("sign_ark_tx", function!(rb_sign_ark_tx, 2))?;
    module.define_module_function("sign_checkpoint", function!(rb_sign_checkpoint, 2))?;
    module.define_module_function("merge_sigs", function!(rb_merge_sigs, 2))?;
    module.define_module_function("sign_refresh", function!(rb_sign_refresh, -1))?;
    module.define_module_function("sign_delegate", function!(rb_sign_delegate, 3))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connected_client_keeps_settings_changed_while_it_was_connecting() {
        let inner = Mutex::new(EscrowClient::new("http://127.0.0.1:1"));
        let connecting = inner.lock().unwrap().clone();

        inner
            .lock()
            .unwrap()
            .set_timeout(Some(Duration::from_millis(50)));
        inner.lock().unwrap().set_refresh_timeout(None);
        store_connected(&inner, connecting).unwrap();

        let client = inner.lock().unwrap();
        assert_eq!(client.timeout(), Some(Duration::from_millis(50)));
        assert_eq!(client.refresh_timeout(), None);
    }
}
