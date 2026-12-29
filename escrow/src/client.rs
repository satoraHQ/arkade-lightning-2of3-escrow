use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ark_core::VtxoList;
use ark_core::batch::Delegate;
use ark_core::server::{self, GetVtxosRequest};
use bitcoin::key::Keypair;
use bitcoin::{OutPoint, Psbt, ScriptBuf, Txid, XOnlyPublicKey};
use rand::rngs::OsRng;

use crate::FeeOutput;
use crate::contract::{EscrowContract, SignerSet};
#[allow(deprecated)]
use crate::delegate::DelegateVtxo;
use crate::refresh::{RefreshInput, RefreshIntent, RefreshVtxo};
use crate::spend::{self, EscrowVtxo};
use crate::spend_store::{PendingSpend, SpendStage, SpendStore, psbt_from_base64, psbt_to_base64};
use crate::verify;

const MAX_INDEXER_PAGES: usize = 100;

#[derive(Clone, Debug)]
pub struct EscrowVtxoStatus {
    pub outpoint: OutPoint,
    pub created_at: i64,
    pub expires_at: i64,
    pub amount: bitcoin::Amount,
    pub spendable_offchain: bool,
    pub recoverable: bool,
    pub is_swept: bool,
    /// The script this VTXO pays: always one of the escrow's candidate scripts, since VTXOs paying
    /// anything else are dropped when listed. The server can echo a requested script, so this
    /// proves nothing on its own; [`EscrowClient::verify_escrow_vtxo`] does.
    pub script: ScriptBuf,
    /// The commitment transactions the server claims this VTXO descends from. Unverified: it is
    /// the server's word until the chain is walked and the root checked against Bitcoin.
    pub commitment_txids: Vec<Txid>,
    /// Set when the VTXO is not yet a batch-tree leaf, so its funds rest on the server not
    /// double-spending it before the next settlement.
    pub is_preconfirmed: bool,
}

struct ResolvedEscrowVtxo {
    contract: EscrowContract,
    vtxo: EscrowVtxo,
}

struct ResolvedRefreshVtxo {
    contract: EscrowContract,
    vtxo: RefreshVtxo,
}

/// Wraps an `ark_grpc::Client` with escrow-specific helpers.
#[derive(Clone)]
pub struct EscrowClient {
    grpc: ark_grpc::Client,
    server_info: Arc<RwLock<Option<server::Info>>>,
    timeout: Option<Duration>,
    refresh_timeout: Option<Duration>,
}

/// Default timeout for Arkade network operations other than refresh.
///
/// Long enough for a `submit`/`finalize` round-trip on a loaded server,
/// short enough that a hung connection does not block a release forever.
/// Callers that pick their own value should keep it well above the server's
/// typical `submit` latency: a timeout that fires after the server has
/// accepted a submit is the one case the spend store cannot recover from
/// without operator help.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default overall deadline for a refresh batch ceremony.
pub const DEFAULT_REFRESH_TIMEOUT: Duration = Duration::from_secs(120);

impl EscrowClient {
    /// Create a client with [`DEFAULT_TIMEOUT`] and [`DEFAULT_REFRESH_TIMEOUT`].
    pub fn new(url: &str) -> Self {
        let server_info = Arc::new(RwLock::new(None));
        let mut grpc = ark_grpc::Client::new(url.to_string());

        let hook_server_info = server_info.clone();
        grpc.set_info_refresh_hook(move |info| {
            let mut guard = hook_server_info.write().map_err(
                |_| -> Box<dyn std::error::Error + Send + Sync> {
                    "server info cache lock poisoned".into()
                },
            )?;
            *guard = Some(info);
            Ok(())
        });

        Self {
            grpc,
            server_info,
            timeout: Some(DEFAULT_TIMEOUT),
            refresh_timeout: Some(DEFAULT_REFRESH_TIMEOUT),
        }
    }

    pub fn new_with_timeout(url: &str, timeout: Duration) -> Self {
        let mut client = Self::new(url);
        client.set_timeout(Some(timeout));
        client
    }

    /// Set the timeout applied to Arkade network operations other than refresh
    /// (default: [`DEFAULT_TIMEOUT`]). `None` disables this timeout. Refresh
    /// has its own ceremony deadline; see [`Self::set_refresh_timeout`].
    pub fn set_timeout(&mut self, timeout: Option<Duration>) {
        self.timeout = timeout;
    }

    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Set the overall deadline for a refresh batch ceremony (default: 120s).
    /// This includes intent registration and waiting for batch events. Configure
    /// it to accommodate the server's batch schedule and signing time.
    /// `None` disables the refresh deadline. The ordinary request timeout is
    /// independent and does not apply inside the ceremony.
    pub fn set_refresh_timeout(&mut self, timeout: Option<Duration>) {
        self.refresh_timeout = timeout;
    }

    pub fn refresh_timeout(&self) -> Option<Duration> {
        self.refresh_timeout
    }

    /// Connect to the Arkade server and fetch server info.
    pub async fn connect(&mut self) -> Result<server::Info> {
        // Ensure a TLS crypto provider is installed (needed for https:// URLs)
        // rustls 0.23.48 deprecates the ring provider for lacking post-quantum key exchange;
        // the other one, aws-lc-rs, needs a C toolchain in every build of the extension
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        Self::run_with_timeout(self.timeout, "connecting to Arkade", self.grpc.connect())
            .await
            .context("connecting to Arkade")?;
        let info =
            Self::run_with_timeout(self.timeout, "getting server info", self.grpc.get_info())
                .await
                .context("getting server info")?;
        self.store_server_info(info.clone())?;
        Ok(info)
    }

    pub fn server_info(&self) -> Result<server::Info> {
        self.server_info
            .read()
            .map_err(|_| anyhow::anyhow!("server info cache lock poisoned"))?
            .clone()
            .context("not connected — call connect() first")
    }

    /// Find the escrow VTXO on Arkade by looking up the contract's address.
    ///
    /// Returns the first spendable offchain VTXO matching the escrow address,
    /// or None if no funded escrow exists. If the escrow address was funded
    /// more than once, use [`EscrowClient::find_spendable_escrow_vtxos`] or
    /// [`EscrowClient::build_release_for_outpoint`] to choose a specific VTXO.
    pub async fn find_escrow_vtxo(&self, contract: &EscrowContract) -> Result<Option<EscrowVtxo>> {
        Ok(self
            .find_spendable_escrow_vtxos(contract)
            .await?
            .into_iter()
            .next())
    }

    /// Find all escrow VTXOs that can currently be spent offchain.
    pub async fn find_spendable_escrow_vtxos(
        &self,
        contract: &EscrowContract,
    ) -> Result<Vec<EscrowVtxo>> {
        let (_, _, vtxo_list) = self.list_candidate_vtxos(contract).await?;

        Ok(vtxo_list
            .spendable_offchain()
            .map(|v| EscrowVtxo {
                outpoint: v.outpoint,
                amount: v.amount,
            })
            .collect())
    }

    /// Find all unspent escrow VTXOs with enough status metadata for caller-side selection.
    pub async fn find_escrow_vtxo_statuses(
        &self,
        contract: &EscrowContract,
    ) -> Result<Vec<EscrowVtxoStatus>> {
        let (_, _, vtxo_list) = self.list_candidate_vtxos(contract).await?;

        Ok(vtxo_list
            .spendable_offchain()
            .map(|v| EscrowVtxoStatus {
                outpoint: v.outpoint,
                created_at: v.created_at,
                expires_at: v.expires_at,
                amount: v.amount,
                spendable_offchain: true,
                recoverable: false,
                is_swept: v.is_swept,
                script: v.script.clone(),
                commitment_txids: v.commitment_txids.clone(),
                is_preconfirmed: v.is_preconfirmed,
            })
            .chain(vtxo_list.recoverable().map(|v| EscrowVtxoStatus {
                outpoint: v.outpoint,
                created_at: v.created_at,
                expires_at: v.expires_at,
                amount: v.amount,
                spendable_offchain: false,
                recoverable: true,
                is_swept: v.is_swept,
                script: v.script.clone(),
                commitment_txids: v.commitment_txids.clone(),
                is_preconfirmed: v.is_preconfirmed,
            }))
            .collect())
    }

    /// Check that the escrow VTXO at `outpoint` is backed by Bitcoin rather than by the indexer's
    /// word, see [`crate::verify`].
    ///
    /// `amount` is what the caller took the VTXO to be worth when it selected it. The listing is
    /// fetched again here, so only this argument ties the proof to the caller's decision.
    /// `bitcoin` is what the caller read from Bitcoin, see [`verify::BitcoinView`]. Returns where
    /// the VTXO's path meets Bitcoin; the caller decides how deep those outputs must be buried,
    /// see [`verify::ExitPath`].
    pub async fn verify_escrow_vtxo(
        &self,
        contract: &EscrowContract,
        outpoint: OutPoint,
        amount: bitcoin::Amount,
        bitcoin: &verify::BitcoinView,
    ) -> Result<verify::ExitPath> {
        let (info, _, vtxo_list) = self.list_candidate_vtxos(contract).await?;
        let vtxo = vtxo_list
            .all_unspent()
            .find(|v| v.outpoint == outpoint)
            .cloned()
            .with_context(|| format!("escrow VTXO not found: {outpoint}"))?;
        let operator_keys = std::iter::once(info.signer_pk)
            .chain(info.deprecated_signers.iter().map(|signer| signer.pk))
            .map(|pk| pk.x_only_public_key().0)
            .collect::<Vec<_>>();

        let chains = self.fetch_vtxo_chain(outpoint).await?;
        let virtual_txids = chains
            .inner
            .iter()
            .filter(|c| !matches!(c.tx_type, server::ChainedTxType::Commitment))
            .map(|c| c.txid.to_string())
            .collect();
        let virtual_txs = self.fetch_virtual_txs(virtual_txids).await?;

        verify::verify_vtxo_chain(
            outpoint,
            &vtxo.script,
            amount,
            &chains,
            &virtual_txs,
            bitcoin,
            &operator_keys,
            &[info.forfeit_pk.x_only_public_key().0],
        )
    }

    async fn fetch_vtxo_chain(&self, outpoint: OutPoint) -> Result<server::VtxoChains> {
        let mut inner = Vec::new();
        let mut page_token = None;

        // ponytail: a fixed page cap stops an indexer that never ends the cursor; raise it if
        // escrow VTXOs ever sit on chains this long.
        for _ in 0..MAX_INDEXER_PAGES {
            let response = Self::run_with_timeout(
                self.timeout,
                "getting VTXO chain",
                self.grpc
                    .get_vtxo_chain(Some(outpoint), None, None, page_token),
            )
            .await
            .context("getting VTXO chain")?;
            inner.extend(response.chains.inner);

            page_token = response.next_page_token;
            if page_token.is_none() {
                return Ok(server::VtxoChains { inner });
            }
        }

        bail!("VTXO chain for {outpoint} spans more than {MAX_INDEXER_PAGES} pages")
    }

    /// The indexer may answer a large request in parts, so ask again for whatever is still
    /// missing until it stops handing over anything new. What never arrives is reported by
    /// [`verify::verify_vtxo_chain`] by txid.
    async fn fetch_virtual_txs(&self, mut missing: Vec<String>) -> Result<Vec<Psbt>> {
        let mut txs = Vec::new();

        while !missing.is_empty() {
            let response = Self::run_with_timeout(
                self.timeout,
                "getting virtual transactions",
                self.grpc.get_virtual_txs(missing.clone(), None, None),
            )
            .await
            .context("getting virtual transactions")?;

            let before = missing.len();
            for psbt in response.txs {
                let txid = psbt.unsigned_tx.compute_txid().to_string();
                if let Some(index) = missing.iter().position(|t| *t == txid) {
                    missing.swap_remove(index);
                    txs.push(psbt);
                }
            }
            if missing.len() == before {
                break;
            }
        }

        Ok(txs)
    }

    /// Find one spendable escrow VTXO by outpoint.
    pub async fn find_spendable_escrow_vtxo_by_outpoint(
        &self,
        contract: &EscrowContract,
        outpoint: OutPoint,
    ) -> Result<Option<EscrowVtxo>> {
        Ok(self
            .find_spendable_escrow_vtxos(contract)
            .await?
            .into_iter()
            .find(|v| v.outpoint == outpoint))
    }

    /// Build a release transaction for a specific spendable escrow VTXO.
    ///
    /// The VTXO amount is loaded from Arkade, avoiding caller-supplied amount
    /// mismatches when the escrow address has multiple VTXOs.
    pub async fn build_release_for_outpoint(
        &self,
        contract: &EscrowContract,
        outpoint: OutPoint,
        buyer_dest: &ark_core::ArkAddress,
        fee_outputs: &[FeeOutput],
        signer_set: SignerSet,
    ) -> Result<spend::EscrowTransaction> {
        let (info, resolved) = self
            .resolve_spendable_escrow_vtxo(contract, outpoint)
            .await?;

        spend::build_release_tx(
            &resolved.contract,
            &resolved.vtxo,
            buyer_dest,
            fee_outputs,
            signer_set,
            &info,
        )
    }

    /// Build a refund transaction for a specific spendable escrow VTXO.
    ///
    /// The VTXO amount is loaded from Arkade, avoiding caller-supplied amount
    /// mismatches when the escrow address has multiple VTXOs.
    pub async fn build_refund_for_outpoint(
        &self,
        contract: &EscrowContract,
        outpoint: OutPoint,
        seller_dest: &ark_core::ArkAddress,
        signer_set: SignerSet,
    ) -> Result<spend::EscrowTransaction> {
        let (info, resolved) = self
            .resolve_spendable_escrow_vtxo(contract, outpoint)
            .await?;

        spend::build_refund_tx(
            &resolved.contract,
            &resolved.vtxo,
            seller_dest,
            signer_set,
            &info,
        )
    }

    /// Find all unspent escrow VTXOs and report whether any are recoverable.
    ///
    /// Returns `(vtxos, any_recoverable)` where `vtxos` contains all unspent
    /// VTXOs at the escrow address and `any_recoverable` is true if offchain
    /// spending is not possible for at least one of them.
    pub async fn find_refresh_vtxos(
        &self,
        contract: &EscrowContract,
    ) -> Result<(Vec<RefreshVtxo>, bool)> {
        let (_, _, vtxo_list) = self.list_candidate_vtxos(contract).await?;

        let mut vtxos = Vec::new();
        let mut any_recoverable = false;

        for v in vtxo_list.spendable_offchain() {
            vtxos.push(RefreshVtxo {
                outpoint: v.outpoint,
                amount: v.amount,
                is_swept: v.is_swept,
            });
        }

        for v in vtxo_list.recoverable() {
            any_recoverable = true;
            vtxos.push(RefreshVtxo {
                outpoint: v.outpoint,
                amount: v.amount,
                is_swept: v.is_swept,
            });
        }

        Ok((vtxos, any_recoverable))
    }

    /// Find all unspent escrow VTXOs and check recoverability.
    ///
    /// Deprecated: use [`EscrowClient::find_refresh_vtxos`] for refresh flows.
    #[allow(deprecated)]
    pub async fn find_escrow_vtxos(
        &self,
        contract: &EscrowContract,
    ) -> Result<(Vec<DelegateVtxo>, bool)> {
        let (vtxos, any_recoverable) = self.find_refresh_vtxos(contract).await?;
        Ok((
            vtxos
                .into_iter()
                .map(|v| DelegateVtxo {
                    outpoint: v.outpoint,
                    amount: v.amount,
                    is_swept: v.is_swept,
                })
                .collect(),
            any_recoverable,
        ))
    }

    /// Prepare a refresh intent, resolving old/current server signer contracts automatically.
    pub async fn prepare_refresh(
        &self,
        contract: &EscrowContract,
        vtxos: &[RefreshVtxo],
        signer_set: SignerSet,
        refresh_cosigner_pk: bitcoin::secp256k1::PublicKey,
    ) -> Result<RefreshIntent> {
        let (info, resolved_vtxos) = self.resolve_refresh_vtxos(contract, vtxos).await?;
        let inputs = resolved_vtxos
            .iter()
            .map(|resolved| RefreshInput {
                contract: &resolved.contract,
                vtxo: &resolved.vtxo,
            })
            .collect::<Vec<_>>();

        crate::refresh::prepare_refresh_resolved(
            contract,
            &inputs,
            signer_set,
            refresh_cosigner_pk,
            &info,
        )
    }

    /// Execute a refresh via the Arkade batch ceremony.
    ///
    /// The `refresh` must contain fully-signed intent + forfeit PSBTs (signed
    /// by all selected escrow-leaf parties). The `refresh_cosigner_kp` is the
    /// refresh cosigner keypair whose public key was committed in the intent.
    ///
    /// Blocks until the batch ceremony completes (~10-30s). Returns the
    /// commitment transaction ID. Uses [`Self::refresh_timeout`] for the entire
    /// ceremony, independently of [`Self::timeout`].
    pub async fn refresh_escrow(
        &self,
        refresh: RefreshIntent,
        refresh_cosigner_kp: Keypair,
    ) -> Result<Txid> {
        let info = self.server_info()?;
        let mut rng = OsRng;
        if let Some(delete) = &refresh.delete_intent {
            // Refuse a miswired delete proof before anything is sent, so the
            // cleanup below never fires it at the wrong inputs either.
            crate::refresh::ensure_same_inputs(&refresh.intent, delete)?;
        }
        let delete = refresh.delete_intent.clone();

        let result = Self::run_with_timeout(
            self.refresh_timeout,
            "refreshing escrow",
            crate::refresh::execute_refresh(
                &self.grpc,
                &info,
                &mut rng,
                refresh,
                refresh_cosigner_kp,
            ),
        )
        .await;

        // A failed or timed-out ceremony may leave this attempt's intent
        // queued on the server, holding the inputs. Withdraw it so the next
        // attempt does not start with "already registered". Best effort and
        // single-shot: an intent inside a running batch is not queued now
        // and comes back if that batch fails; the next attempt handles that.
        if let (Err(_), Some(delete)) = (&result, delete) {
            match self.delete_refresh_intent(delete).await {
                Ok(true) => tracing::info!("Withdrew refresh intent after failed ceremony"),
                Ok(false) => tracing::info!(
                    "No queued refresh intent to withdraw after failed ceremony \
                     (it may be inside a running batch)"
                ),
                Err(e) => tracing::warn!(
                    error = %e,
                    "Could not withdraw refresh intent after failed ceremony; \
                     the next attempt will delete it before registering"
                ),
            }
        }
        result
    }

    /// Delete queued intents that spend the inputs of a `delete` intent
    /// (see [`RefreshIntent::delete_intent`]). Returns whether anything was
    /// deleted; `Ok(false)` means nothing was queued at that moment. One
    /// attempt, bounded by the ordinary request timeout (or
    /// [`DEFAULT_TIMEOUT`] if that is disabled).
    pub async fn delete_refresh_intent(
        &self,
        delete_intent: ark_core::intent::Intent,
    ) -> Result<bool> {
        Self::run_with_timeout(
            Some(self.timeout.unwrap_or(DEFAULT_TIMEOUT)),
            "deleting refresh intent",
            crate::refresh::delete_intent(&self.grpc, delete_intent, 1),
        )
        .await
    }

    /// Execute a delegate settlement via the Arkade batch ceremony.
    ///
    /// Deprecated: use [`EscrowClient::refresh_escrow`] for recoverable escrow
    /// VTXOs, then perform the normal offchain flow.
    #[deprecated(
        note = "direct delegate settlement is legacy; use refresh_escrow followed by normal offchain spend"
    )]
    pub async fn settle_delegate(&self, delegate: Delegate, cosigner_kp: Keypair) -> Result<Txid> {
        let info = self.server_info()?;
        let mut rng = OsRng;

        #[allow(deprecated)]
        Self::run_with_timeout(
            self.timeout,
            "settling delegate",
            crate::delegate::settle_delegate(&self.grpc, &info, &mut rng, delegate, cosigner_kp),
        )
        .await
    }

    /// Spend an escrow VTXO offchain with crash recovery via the
    /// [`SpendStore`].
    ///
    /// Uses Arkade's one-shot submit (the server finalizes within `submit`
    /// when it receives the checkpoints fully party-signed), with a
    /// persistence guard so that a crash at any point is recoverable. A
    /// separate `finalize` is only sent when the server accepted the spend
    /// without finalizing it, so that nothing is left pending.
    ///
    /// # Flow
    ///
    /// 1. Check the store for a pending spend with `id`. If found, load the
    ///    fully-signed checkpoints from the store and jump straight to
    ///    finalization.
    /// 2. Otherwise: merge each party's signatures into the checkpoints and
    ///    submit them with the `merged_ark_tx`. If the server finalized on
    ///    submit, record the spend as finalized. If it did not, persist
    ///    the fully-signed checkpoints, then finalize.
    ///
    /// # Arguments
    ///
    /// - `store` — persistence backend for crash recovery and evidence. A
    ///   record is written *before* `submit` is sent, upgraded with the
    ///   server's verified ark tx co-signature after `submit`, marked
    ///   finalized after `finalize`, and removed only if the server
    ///   definitively rejects the submit. Calling this method again with the
    ///   same `id` (or [`resume_pending_spend`]) resumes from the recorded
    ///   stage; a finalized record returns its txid without a server call.
    ///   Callers may also use the store as a local proxy for "pending
    ///   offchain spend" status until Arkade exposes that status explicitly
    ///   for escrow VTXOs.
    /// - `id` — application-level identifier for deduplication (e.g. trade ID).
    ///   An `id` is bound to one ark transaction for good: while a record
    ///   exists for it, the persisted transaction is resumed, and supplying a
    ///   different `merged_ark_tx` under the same `id` is an error.
    ///
    /// # Recovery limits
    ///
    /// A record at the `submitting` stage is re-submitted as recorded. If the
    /// server had already accepted the original request (response lost in
    /// flight), it answers "duplicated offchain tx". The client then reads
    /// the co-signed ark tx and the server-signed checkpoints back from the
    /// indexer, verifies them, and sends `finalize`: a no-op if the server
    /// finalized on submit, the missing step if the transaction was pending.
    ///
    /// That recovery needs an indexer that serves the server's signatures.
    /// If it withholds them (or is unreachable), the call fails, the record
    /// is kept at `submitting`, and a later retry tries again; recovering
    /// without the indexer would need `GetPendingTx` with a proof signed by
    /// both escrow parties, which this crate does not implement.
    ///
    /// [`resume_pending_spend`]: EscrowClient::resume_pending_spend
    /// - `merged_ark_tx` — the ark_tx PSBT with all non-server signatures
    ///   already merged (e.g. arbiter + buyer, or arbiter + seller).
    /// - `unsigned_checkpoints` — the raw unsigned checkpoint PSBTs. The
    ///   party signatures are merged into them before submit, so the server
    ///   receives the checkpoint signatures before it returns its
    ///   co-signature on the ark_tx (see docs/protocol.md).
    /// - `party_signed_checkpoints` — each signing party's independently signed
    ///   checkpoint PSBTs. Outer slice: one entry per party. Inner slice: one
    ///   PSBT per checkpoint, matching `unsigned_checkpoints` in order.
    ///
    /// # Concurrency
    ///
    /// Callers must not run two calls for the same `id` concurrently; the
    /// store is not a lock. If they do, the attempt token in the record keeps
    /// a finished attempt from deleting a record written by the other one.
    ///
    /// # Returns
    ///
    /// The Arkade transaction ID on success.
    pub async fn spend_escrow_offchain(
        &self,
        store: &(impl SpendStore + ?Sized),
        id: &str,
        merged_ark_tx: Psbt,
        unsigned_checkpoints: Vec<Psbt>,
        party_signed_checkpoints: &[&[Psbt]],
    ) -> Result<Txid> {
        // Resume a previous attempt if one is recorded.
        if let Some(pending) = store.load(id).context("loading pending spend")? {
            let supplied = merged_ark_tx.unsigned_tx.compute_txid().to_string();
            anyhow::ensure!(
                supplied == pending.ark_txid,
                "spend id {id} is already bound to ark txid {}; refusing a different transaction \
                 ({supplied}) under the same id",
                pending.ark_txid
            );
            return self.resume_recorded(store, pending).await;
        }

        // Validate everything that could fail locally after the server has
        // accepted the submit, before persisting or sending anything: with
        // one-shot submit the spend is final by the time the response is
        // checked, so a transaction this client cannot verify must not go out.
        spend::check_spend_shape(&merged_ark_tx, &unsigned_checkpoints)
            .context("escrow spend is not in the expected shape; nothing was sent")?;
        let expected = unsigned_checkpoints.len();
        anyhow::ensure!(expected > 0, "no checkpoints to submit");
        for (i, party_cps) in party_signed_checkpoints.iter().enumerate() {
            anyhow::ensure!(
                party_cps.len() == expected,
                "party {i} has {} checkpoints, expected {expected}",
                party_cps.len(),
            );
            for (j, (party_cp, unsigned_cp)) in
                party_cps.iter().zip(&unsigned_checkpoints).enumerate()
            {
                anyhow::ensure!(
                    party_cp.unsigned_tx == unsigned_cp.unsigned_tx
                        && party_cp.inputs.len() == unsigned_cp.inputs.len(),
                    "party {i} checkpoint {j} does not match unsigned checkpoint {j}",
                );
            }
        }

        let ark_txid = merged_ark_tx.unsigned_tx.compute_txid();
        let pending = PendingSpend {
            id: id.to_string(),
            ark_txid: ark_txid.to_string(),
            signed_checkpoints: vec![],
            stage: SpendStage::Submitting,
            token: PendingSpend::new_token(),
            ark_tx: Some(psbt_to_base64(&merged_ark_tx)),
            unsigned_checkpoints: unsigned_checkpoints.iter().map(psbt_to_base64).collect(),
            party_signed_checkpoints: party_signed_checkpoints
                .iter()
                .map(|cps| cps.iter().map(psbt_to_base64).collect())
                .collect(),
            server_signed_ark_tx: None,
        };

        // Persist before the request leaves the process. If this fails,
        // nothing has been sent and the caller can simply retry.
        store
            .save(&pending)
            .context("persisting pending spend before submit")?;

        self.submit_and_finalize(
            store,
            pending,
            merged_ark_tx,
            unsigned_checkpoints,
            party_signed_checkpoints,
            true,
        )
        .await
    }

    /// Resume the recorded spend for `id` without supplying transaction data.
    ///
    /// Returns `Ok(None)` if no record exists. Otherwise behaves exactly like
    /// [`spend_escrow_offchain`] does when it finds a record: re-sends the
    /// recorded `submit` or `finalize`, marks the record finalized on
    /// success, or returns the txid at once if it already is.
    ///
    /// [`spend_escrow_offchain`]: EscrowClient::spend_escrow_offchain
    pub async fn resume_pending_spend(
        &self,
        store: &(impl SpendStore + ?Sized),
        id: &str,
    ) -> Result<Option<Txid>> {
        match store.load(id).context("loading pending spend")? {
            Some(pending) => self.resume_recorded(store, pending).await.map(Some),
            None => Ok(None),
        }
    }

    /// Drive a recorded spend from its persisted stage to completion.
    async fn resume_recorded(
        &self,
        store: &(impl SpendStore + ?Sized),
        pending: PendingSpend,
    ) -> Result<Txid> {
        let ark_txid: Txid = pending
            .ark_txid
            .parse()
            .context("invalid ark_txid in pending spend")?;

        match pending.stage {
            SpendStage::Finalized => {
                tracing::info!(%ark_txid, "Spend already finalized");
                Ok(ark_txid)
            }
            SpendStage::Submitted => {
                // Fail closed: a record is only driven to `finalized` on
                // evidence of the server's commitment, so the stored
                // co-signature is checked again here. A record without it
                // predates the check (or was tampered with).
                let evidence = pending
                    .server_signed_ark_tx
                    .as_deref()
                    .with_context(|| {
                        format!(
                            "pending spend {} (ark txid {ark_txid}) at submitted stage has no \
                             verified server co-signature on record; refusing to finalize",
                            pending.id
                        )
                    })
                    .and_then(psbt_from_base64)
                    .context("decoding persisted co-signed ark tx")?;
                anyhow::ensure!(
                    evidence.unsigned_tx.compute_txid() == ark_txid,
                    "persisted co-signed ark tx does not match recorded ark txid {ark_txid}"
                );
                spend::verify_server_ark_tx_sig(&evidence, &evidence)
                    .context("re-verifying persisted server co-signature before finalize")?;

                let final_checkpoints: Vec<Psbt> = pending
                    .signed_checkpoints
                    .iter()
                    .map(|b64| psbt_from_base64(b64))
                    .collect::<Result<_>>()
                    .context("decoding persisted checkpoint PSBTs")?;
                // The ark tx spends the checkpoint outputs: every stored
                // checkpoint must be one of its inputs, or the signatures
                // about to be released belong to some other transaction.
                anyhow::ensure!(
                    !final_checkpoints.is_empty()
                        && final_checkpoints.iter().all(|cp| {
                            let cp_txid = cp.unsigned_tx.compute_txid();
                            evidence
                                .unsigned_tx
                                .input
                                .iter()
                                .any(|i| i.previous_output.txid == cp_txid)
                        }),
                    "persisted checkpoints are not inputs of the recorded ark tx {ark_txid}"
                );
                tracing::info!(%ark_txid, "Resuming finalization of pending spend");

                self.finalize_and_record(store, &pending, ark_txid, final_checkpoints)
                    .await
            }
            SpendStage::Submitting => {
                tracing::info!(
                    %ark_txid,
                    "Resuming pending spend whose submit outcome is unknown; resubmitting"
                );

                let ark_tx = pending
                    .ark_tx
                    .as_deref()
                    .context("pending spend at submitting stage has no ark tx")
                    .and_then(psbt_from_base64)
                    .context("decoding persisted ark tx")?;
                let unsigned_checkpoints: Vec<Psbt> = pending
                    .unsigned_checkpoints
                    .iter()
                    .map(|b64| psbt_from_base64(b64))
                    .collect::<Result<_>>()
                    .context("decoding persisted unsigned checkpoints")?;
                let party_cps: Vec<Vec<Psbt>> = pending
                    .party_signed_checkpoints
                    .iter()
                    .map(|cps| cps.iter().map(|b64| psbt_from_base64(b64)).collect())
                    .collect::<Result<_>>()
                    .context("decoding persisted party checkpoints")?;
                let party_refs: Vec<&[Psbt]> = party_cps.iter().map(Vec::as_slice).collect();

                self.submit_and_finalize(
                    store,
                    pending,
                    ark_tx,
                    unsigned_checkpoints,
                    &party_refs,
                    false,
                )
                .await
            }
        }
    }

    /// Submit with party-signed checkpoints, record the server's signatures,
    /// finalize separately if the server did not, mark the record.
    /// `pending` must already be persisted at [`SpendStage::Submitting`].
    ///
    /// `first_attempt` is true when this process wrote the record just now,
    /// so a definitive server rejection proves the server never accepted
    /// the transaction and the record can be cleared. On a resume the same
    /// rejection ("inputs already locked") may be caused by the original,
    /// accepted submit, so the record is kept.
    async fn submit_and_finalize(
        &self,
        store: &(impl SpendStore + ?Sized),
        mut pending: PendingSpend,
        merged_ark_tx: Psbt,
        unsigned_checkpoints: Vec<Psbt>,
        party_signed_checkpoints: &[&[Psbt]],
        first_attempt: bool,
    ) -> Result<Txid> {
        // One-shot submit: the checkpoints go out already carrying every
        // party signature, so arkd co-signs and finalizes within this one
        // request and no pending transaction
        // is left behind if the process dies afterwards. Nothing has been
        // sent yet if this merge fails.
        let signed_checkpoints =
            Self::merge_all_checkpoint_sigs(&unsigned_checkpoints, party_signed_checkpoints)
                .context("merging party checkpoint signatures before submit")?;

        let (ark_txid, server_signed_ark_tx, final_checkpoints, finalized) = match self
            .submit_internal(merged_ark_tx.clone(), signed_checkpoints.clone())
            .await
        {
            Ok(res) => res,
            Err(e)
                if Self::is_duplicate_submit(&e)
                    || (!first_attempt && Self::is_already_spent(&e)) =>
            {
                // The server already holds this transaction: an earlier
                // submit was accepted and its response never recorded. What
                // that response carried is public in the indexer, so rebuild
                // it from there and carry on as if it had just arrived. The
                // `finalize` that follows is a no-op on a transaction the
                // server finalized on submit, and completes a pending one.
                match self
                    .recover_accepted_submit(&merged_ark_tx, &signed_checkpoints)
                    .await
                {
                    Ok((cosigned_ark_tx, checkpoints)) => {
                        tracing::info!(
                            ark_txid = %pending.ark_txid,
                            "Server already holds this spend; recovered its signatures from the indexer"
                        );
                        (
                            merged_ark_tx.unsigned_tx.compute_txid(),
                            cosigned_ark_tx,
                            checkpoints,
                            false,
                        )
                    }
                    Err(recover_err) => {
                        return Err(e.context(format!(
                            "submitting offchain transaction {} (the server already holds it; \
                             pending record {} retained; recovering the server's signatures \
                             from the indexer failed: {recover_err:#})",
                            pending.ark_txid, pending.id
                        )));
                    }
                }
            }
            Err(e) if first_attempt && Self::is_definitive_rejection(&e) => {
                // The server answered and said no: nothing is locked on its
                // side, so a retry with corrected data must not replay this.
                // The party-signed checkpoints did travel with the request.
                tracing::warn!(
                    ark_txid = %pending.ark_txid,
                    id = %pending.id,
                    "Server rejected a submit that carried the parties' checkpoint signatures"
                );
                let cleared = store
                    .remove_if(&pending.id, &pending.token)
                    .context("clearing rejected spend record")?;
                return Err(e.context(format!(
                    "offchain transaction {} rejected by server (pending record {} {})",
                    pending.ark_txid,
                    pending.id,
                    if cleared {
                        "cleared"
                    } else {
                        "not ours; left untouched"
                    }
                )));
            }
            Err(e) => {
                return Err(e.context(format!(
                    "submitting offchain transaction {} (pending record {} retained; \
                     retry with the same id resubmits it)",
                    pending.ark_txid, pending.id
                )));
            }
        };
        anyhow::ensure!(
            ark_txid.to_string() == pending.ark_txid,
            "submitted ark txid {ark_txid} differs from recorded {}",
            pending.ark_txid
        );

        // The returned checkpoints are the submitted ones (party signatures
        // included) plus the server's signatures, so there is nothing left
        // to merge after the server has accepted the spend.
        pending.signed_checkpoints = final_checkpoints.iter().map(psbt_to_base64).collect();
        pending.server_signed_ark_tx = Some(psbt_to_base64(&server_signed_ark_tx));
        pending.ark_tx = None;
        pending.unsigned_checkpoints.clear();
        pending.party_signed_checkpoints.clear();

        // "Finalized on submit" is read off the response: the server returned
        // the checkpoints still carrying the party signatures. Only believe
        // it if the checkpoints are also fully signed, server included. A
        // response that merely echoes them back is finalized separately,
        // which either completes the spend or says why it is not final.
        let fully_signed = final_checkpoints
            .iter()
            .try_for_each(spend::verify_checkpoint_fully_signed);
        if finalized {
            match fully_signed {
                Ok(()) => {
                    tracing::info!(%ark_txid, "Offchain TX finalized on submit (one-shot)");
                    // A failed write would leave a final spend looking
                    // pending, so try twice. If both fail, a retry with the
                    // same id recovers through the duplicate-submit path.
                    return Self::record_finalized(store, &pending, ark_txid)
                        .or_else(|_| Self::record_finalized(store, &pending, ark_txid))
                        .with_context(|| {
                            format!(
                                "offchain transaction {ark_txid} was finalized by the server on \
                                 submit, but the record for {} could not be updated; retry with \
                                 the same id to record it",
                                pending.id
                            )
                        });
                }
                Err(e) => tracing::warn!(
                    %ark_txid,
                    error = %format!("{e:#}"),
                    "Server kept the party signatures on the checkpoints but they are not \
                     fully signed; finalizing separately"
                ),
            }
        }

        // The server holds the spend but has not (verifiably) finalized it:
        // its response was not fully signed, or the signatures were just
        // recovered after a lost response. Never leave that pending. Upgrade
        // the record: from here on a retry only needs to finalize.
        pending.stage = SpendStage::Submitted;
        let saved = match store.save(&pending) {
            Ok(()) => true,
            Err(e) => {
                // The server has accepted the spend. The fully-signed
                // checkpoints are in memory, so finalizing now is still the
                // best outcome; the stale `Submitting` record only matters if
                // finalize fails too, and then the save is retried below.
                tracing::warn!(
                    %ark_txid,
                    error = %e,
                    "Could not persist submitted stage; finalizing from memory"
                );
                false
            }
        };

        tracing::info!(
            %ark_txid,
            "Submitted offchain TX; server did not finalize on submit, finalizing separately"
        );

        let result = self
            .finalize_and_record(store, &pending, ark_txid, final_checkpoints)
            .await;
        if result.is_err() && !saved {
            // Last chance to keep the server's signatures: without this the
            // record stays at `submitting` and a retry resubmits locked inputs.
            if let Err(e) = store.save(&pending) {
                tracing::error!(
                    %ark_txid,
                    error = %e,
                    "Could not persist submitted stage after failed finalize; \
                     server signatures are lost, record stays at submitting"
                );
            }
        }
        result
    }

    /// Whether `err` is a gRPC status that proves the server rejected the
    /// request without acting on it.
    ///
    /// Allowlist, not denylist: tonic also produces statuses on the client
    /// side after a response was received (e.g. `OutOfRange` for an oversized
    /// response, `Unimplemented` for unsupported compression), and those must
    /// stay ambiguous. arkd reports every request rejection as
    /// `InvalidArgument`; `FailedPrecondition` is its version/digest gate;
    /// the auth codes are only ever produced before the request is handled.
    fn is_definitive_rejection(err: &anyhow::Error) -> bool {
        err.chain()
            .find_map(|cause| cause.downcast_ref::<tonic::Status>())
            .is_some_and(|status| {
                matches!(
                    status.code(),
                    tonic::Code::InvalidArgument
                        | tonic::Code::FailedPrecondition
                        | tonic::Code::PermissionDenied
                        | tonic::Code::Unauthenticated
                )
                // arkd answers a re-submit of a transaction it already holds
                // with `INVALID_ARK_PSBT: duplicated offchain tx <txid>`.
                // That is the lost-response case, not a rejection: the
                // record must stay (see `recover_accepted_submit`).
                && !status.message().contains("duplicated offchain tx")
            })
    }

    /// Whether `err` is arkd saying it already holds this very transaction.
    fn is_duplicate_submit(err: &anyhow::Error) -> bool {
        err.chain()
            .find_map(|cause| cause.downcast_ref::<tonic::Status>())
            .is_some_and(|status| status.message().contains("duplicated offchain tx"))
    }

    /// Whether `err` is arkd saying the inputs are spent. On a resubmit the
    /// spender may be our own earlier submit, which arkd has accepted but not
    /// recorded yet; the indexer tells the two apart.
    fn is_already_spent(err: &anyhow::Error) -> bool {
        err.chain()
            .find_map(|cause| cause.downcast_ref::<tonic::Status>())
            .is_some_and(|status| status.message().contains("VTXO_ALREADY_SPENT"))
    }

    /// Rebuild the response of a submit the server accepted earlier from the
    /// indexer: the co-signed ark tx and the checkpoints with the server's
    /// signatures, merged onto `signed_checkpoints` (which carry the party
    /// signatures).
    ///
    /// Nothing the indexer says is taken on trust. The ark tx must be our
    /// transaction with a valid co-signature by the leaf's server key, the
    /// checkpoints must be exactly ours, and after merging every key of each
    /// checkpoint's spend leaf must have a valid signature. An indexer that
    /// withholds the server's signatures therefore fails here and the record
    /// stays as it is.
    async fn recover_accepted_submit(
        &self,
        ark_tx: &Psbt,
        signed_checkpoints: &[Psbt],
    ) -> Result<(Psbt, Vec<Psbt>)> {
        let ark_txid = ark_tx.unsigned_tx.compute_txid();
        let checkpoint_txids: Vec<Txid> = signed_checkpoints
            .iter()
            .map(|cp| cp.unsigned_tx.compute_txid())
            .collect();
        let wanted = std::iter::once(ark_txid)
            .chain(checkpoint_txids.iter().copied())
            .map(|txid| txid.to_string())
            .collect();

        let fetched = Self::run_with_timeout(
            self.timeout,
            "getting virtual transactions",
            self.grpc.get_virtual_txs(wanted, None, None),
        )
        .await
        .context("getting the accepted spend from the indexer")?
        .txs;

        let server_ark_tx = fetched
            .iter()
            .find(|tx| tx.unsigned_tx.compute_txid() == ark_txid)
            .with_context(|| format!("indexer did not return ark tx {ark_txid}"))?;
        let cosigned_ark_tx = spend::verify_server_ark_tx_sig(ark_tx, server_ark_tx)
            .context("verifying server co-signature on the ark tx from the indexer")?;

        let server_checkpoints = fetched
            .iter()
            .filter(|tx| checkpoint_txids.contains(&tx.unsigned_tx.compute_txid()))
            .cloned()
            .collect();
        let checkpoints =
            ark_core::send::bind_checkpoint_transactions(signed_checkpoints, server_checkpoints)
                .context("matching the indexer's checkpoints to the submitted ones")?;
        checkpoints
            .iter()
            .try_for_each(spend::verify_checkpoint_fully_signed)
            .context("checkpoints from the indexer are not fully signed")?;

        Ok((cosigned_ark_tx, checkpoints))
    }

    #[cfg(test)]
    pub(crate) fn is_definitive_rejection_for_test(err: &anyhow::Error) -> bool {
        Self::is_definitive_rejection(err)
    }

    /// Finalize, then mark the record finalized. The record is kept: it
    /// holds the server's verified co-signature and the fully-signed
    /// checkpoints.
    async fn finalize_and_record(
        &self,
        store: &(impl SpendStore + ?Sized),
        pending: &PendingSpend,
        ark_txid: Txid,
        final_checkpoints: Vec<Psbt>,
    ) -> Result<Txid> {
        self.finalize_internal(ark_txid, final_checkpoints).await?;
        Self::record_finalized(store, pending, ark_txid)
    }

    /// Mark `pending` finalized in the store. Only this attempt's record is
    /// upgraded; a record another attempt wrote since is left alone.
    fn record_finalized(
        store: &(impl SpendStore + ?Sized),
        pending: &PendingSpend,
        ark_txid: Txid,
    ) -> Result<Txid> {
        let mut finalized = pending.clone();
        finalized.stage = SpendStage::Finalized;
        let written = store
            .save_if(&finalized)
            .context("recording finalized spend")?;
        if !written {
            tracing::warn!(
                %ark_txid,
                id = %pending.id,
                "Finalized spend record was already replaced or removed; leaving store untouched"
            );
        }
        Ok(ark_txid)
    }

    /// Access the underlying gRPC client.
    pub fn grpc(&self) -> &ark_grpc::Client {
        &self.grpc
    }

    // --- Internal helpers ---

    fn store_server_info(&self, info: server::Info) -> Result<()> {
        *self
            .server_info
            .write()
            .map_err(|_| anyhow::anyhow!("server info cache lock poisoned"))? = Some(info);
        Ok(())
    }

    /// Build one candidate contract per known server key.
    ///
    /// A server key that collides with one of the escrow parties cannot form a
    /// valid contract, so it is skipped rather than failing the whole lookup.
    /// The contract's own server key is always first and always valid, so the
    /// result is never empty.
    fn candidate_contracts(
        contract: &EscrowContract,
        signer_pk: XOnlyPublicKey,
        deprecated_signers: &[server::DeprecatedSigner],
    ) -> Vec<EscrowContract> {
        let mut server_keys = Vec::<XOnlyPublicKey>::new();
        let mut push_unique = |server: XOnlyPublicKey| {
            if !server_keys.contains(&server) {
                server_keys.push(server);
            }
        };

        push_unique(contract.options().server);
        push_unique(signer_pk);
        for deprecated in deprecated_signers {
            push_unique(deprecated.pk.into());
        }

        server_keys
            .into_iter()
            .filter_map(|server| match contract.with_server(server) {
                Ok(candidate) => Some(candidate),
                Err(e) => {
                    tracing::warn!(%server, "Skipping server key that cannot form an escrow contract: {e:#}");
                    None
                }
            })
            .collect()
    }

    async fn list_candidate_vtxos(
        &self,
        contract: &EscrowContract,
    ) -> Result<(server::Info, Vec<EscrowContract>, VtxoList)> {
        let info = self.server_info()?;
        let candidates =
            Self::candidate_contracts(contract, info.signer_pk.into(), &info.deprecated_signers);
        let request =
            GetVtxosRequest::new_for_addresses(candidates.iter().map(EscrowContract::address));

        let response =
            Self::run_with_timeout(self.timeout, "listing VTXOs", self.grpc.list_vtxos(request))
                .await
                .context("listing VTXOs")?;

        let vtxos = Self::retain_candidate_vtxos(response.vtxos, &candidates);
        let vtxo_list = VtxoList::new(info.dust, vtxos);
        Ok((info, candidates, vtxo_list))
    }

    /// The indexer is asked about the candidate addresses, but nothing makes it answer about those
    /// only (HH-ARK-111). A VTXO paying any other script is not this escrow's, whatever the
    /// indexer says, so it is dropped before any funded or recoverable decision sees it.
    fn retain_candidate_vtxos(
        vtxos: Vec<server::VirtualTxOutPoint>,
        candidates: &[EscrowContract],
    ) -> Vec<server::VirtualTxOutPoint> {
        let scripts = candidates
            .iter()
            .map(EscrowContract::script_pubkey)
            .collect::<Vec<_>>();

        vtxos
            .into_iter()
            .filter(|vtxo| {
                let ours = scripts.contains(&vtxo.script);
                if !ours {
                    tracing::warn!(
                        outpoint = %vtxo.outpoint,
                        script = %vtxo.script,
                        "indexer returned a VTXO that does not pay the escrow; ignoring it"
                    );
                }
                ours
            })
            .collect()
    }

    fn contract_for_script(
        candidates: &[EscrowContract],
        script: &ScriptBuf,
    ) -> Result<EscrowContract> {
        candidates
            .iter()
            .find(|contract| contract.script_pubkey() == *script)
            .cloned()
            .with_context(|| format!("escrow contract not found for script pubkey {script}"))
    }

    async fn resolve_spendable_escrow_vtxo(
        &self,
        contract: &EscrowContract,
        outpoint: OutPoint,
    ) -> Result<(server::Info, ResolvedEscrowVtxo)> {
        let (info, candidates, vtxo_list) = self.list_candidate_vtxos(contract).await?;
        let vtxo = vtxo_list
            .spendable_offchain()
            .find(|v| v.outpoint == outpoint)
            .with_context(|| format!("spendable escrow VTXO not found: {outpoint}"))?;
        let contract = Self::contract_for_script(&candidates, &vtxo.script)?;

        Ok((
            info,
            ResolvedEscrowVtxo {
                contract,
                vtxo: EscrowVtxo {
                    outpoint: vtxo.outpoint,
                    amount: vtxo.amount,
                },
            },
        ))
    }

    async fn resolve_refresh_vtxos(
        &self,
        contract: &EscrowContract,
        vtxos: &[RefreshVtxo],
    ) -> Result<(server::Info, Vec<ResolvedRefreshVtxo>)> {
        let (info, candidates, vtxo_list) = self.list_candidate_vtxos(contract).await?;
        let all_unspent = vtxo_list.all_unspent().collect::<Vec<_>>();

        let resolved = vtxos
            .iter()
            .map(|requested| {
                let vtxo = all_unspent
                    .iter()
                    .copied()
                    .find(|v| v.outpoint == requested.outpoint)
                    .with_context(|| {
                        format!(
                            "escrow VTXO not found across signer candidates: {}",
                            requested.outpoint
                        )
                    })?;
                let contract = Self::contract_for_script(&candidates, &vtxo.script)?;

                Ok(ResolvedRefreshVtxo {
                    contract,
                    vtxo: RefreshVtxo {
                        outpoint: vtxo.outpoint,
                        amount: vtxo.amount,
                        is_swept: vtxo.is_swept,
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;

        Ok((info, resolved))
    }

    /// Submit a signed ark_tx + party-signed checkpoint PSBTs to the Arkade
    /// server (one-shot submit).
    ///
    /// Returns the ark txid, the canonical co-signed ark tx (the submitted
    /// PSBT plus the server's verified signature), the checkpoint PSBTs as
    /// submitted plus the signatures the server returned, and whether the
    /// server reported finalizing within this request. It reports that by
    /// returning every checkpoint still carrying the party signatures. The
    /// caller checks that the checkpoints are fully signed before relying
    /// on it, and finalizes separately otherwise.
    ///
    /// Trade-off: the server receives the parties' checkpoint signatures
    /// before it returns its co-signature on the ark tx, so it is trusted
    /// not to keep them without committing to the payout. The co-signature
    /// is still verified here; a response without a valid one is an error,
    /// is never recorded as submitted or finalized, and leaves the pending
    /// record at `submitting` for follow-up.
    async fn submit_internal(
        &self,
        ark_tx: Psbt,
        checkpoint_txs: Vec<Psbt>,
    ) -> Result<(Txid, Psbt, Vec<Psbt>, bool)> {
        let ark_txid = ark_tx.unsigned_tx.compute_txid();
        let res = Self::run_with_timeout(
            self.timeout,
            "submitting offchain transaction",
            self.grpc
                .submit_offchain_transaction_request(ark_tx.clone(), checkpoint_txs.clone()),
        )
        .await
        .context("submitting offchain transaction")?;

        let cosigned_ark_tx = spend::verify_server_ark_tx_sig(&ark_tx, &res.signed_ark_tx)
            .context("verifying server co-signature on ark transaction")?;
        tracing::debug!(%ark_txid, "Server co-signed ark transaction");

        // ark-grpc binds the returned checkpoints to the submitted ones by
        // txid: each is the submitted PSBT (witness script, spend leaf and
        // party signatures intact) plus the signatures the server returned.
        Ok((
            ark_txid,
            cosigned_ark_tx,
            res.signed_checkpoint_txs,
            res.finalized,
        ))
    }

    /// Finalize the offchain transaction with fully-signed checkpoint PSBTs.
    async fn finalize_internal(
        &self,
        ark_txid: Txid,
        signed_checkpoint_txs: Vec<Psbt>,
    ) -> Result<()> {
        Self::run_with_timeout(
            self.timeout,
            "finalizing offchain transaction",
            self.grpc
                .finalize_offchain_transaction(ark_txid, signed_checkpoint_txs),
        )
        .await
        .context("finalizing offchain transaction")?;
        Ok(())
    }

    async fn run_with_timeout<T, E, F>(
        timeout: Option<Duration>,
        operation: &'static str,
        future: F,
    ) -> Result<T>
    where
        F: Future<Output = Result<T, E>>,
        E: Into<anyhow::Error>,
    {
        match timeout {
            Some(duration) => tokio::time::timeout(duration, future)
                .await
                .map_err(|_| {
                    anyhow::anyhow!("{operation} timed out after {}ms", duration.as_millis())
                })?
                .map_err(Into::into),
            None => future.await.map_err(Into::into),
        }
    }

    /// Merge each party's signed checkpoints into the checkpoints that are
    /// about to be submitted.
    ///
    /// For each checkpoint position, starts from the base PSBT and merges in
    /// every party's `tap_script_sigs`.
    fn merge_all_checkpoint_sigs(
        checkpoints: &[Psbt],
        party_signed_checkpoints: &[&[Psbt]],
    ) -> Result<Vec<Psbt>> {
        checkpoints
            .iter()
            .enumerate()
            .map(|(i, checkpoint)| {
                let mut merged = checkpoint.clone();
                for party_cps in party_signed_checkpoints {
                    anyhow::ensure!(
                        party_cps.len() == checkpoints.len(),
                        "party has {} checkpoints, expected {}",
                        party_cps.len(),
                        checkpoints.len(),
                    );
                    spend::merge_ark_tx_sigs(&mut merged, &party_cps[i])?;
                }
                Ok(merged)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::EscrowOptions;
    use bitcoin::Network;
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::{Secp256k1, rand};

    fn deprecated_signer(pk: bitcoin::secp256k1::PublicKey) -> server::DeprecatedSigner {
        server::DeprecatedSigner { pk, cutoff_date: 0 }
    }

    #[test]
    fn new_client_has_bounded_timeouts_by_default() {
        let client = EscrowClient::new("http://localhost:7070");
        assert_eq!(client.timeout(), Some(DEFAULT_TIMEOUT));
        assert_eq!(client.refresh_timeout(), Some(DEFAULT_REFRESH_TIMEOUT));
    }

    #[test]
    fn only_server_side_rejection_codes_are_definitive() {
        let wrapped =
            |code| anyhow::Error::new(tonic::Status::new(code, "x")).context("submitting");
        for code in [
            tonic::Code::InvalidArgument,
            tonic::Code::FailedPrecondition,
            tonic::Code::PermissionDenied,
            tonic::Code::Unauthenticated,
        ] {
            assert!(
                EscrowClient::is_definitive_rejection_for_test(&wrapped(code)),
                "{code:?}"
            );
        }
        for code in [
            tonic::Code::OutOfRange,
            tonic::Code::Unimplemented,
            tonic::Code::NotFound,
            tonic::Code::AlreadyExists,
            tonic::Code::Unavailable,
            tonic::Code::DeadlineExceeded,
            tonic::Code::Internal,
            tonic::Code::Unknown,
            tonic::Code::Ok,
        ] {
            assert!(
                !EscrowClient::is_definitive_rejection_for_test(&wrapped(code)),
                "{code:?}"
            );
        }
        // arkd's duplicate-submit answer means the server already holds the
        // transaction: ambiguous for the record's sake, not a rejection.
        assert!(!EscrowClient::is_definitive_rejection_for_test(
            &anyhow::Error::new(tonic::Status::new(
                tonic::Code::InvalidArgument,
                "INVALID_ARK_PSBT (1): duplicated offchain tx 03617dbe"
            ))
            .context("submitting")
        ));
        // No status at all (our own timeout) is ambiguous.
        assert!(!EscrowClient::is_definitive_rejection_for_test(
            &anyhow::anyhow!("submitting offchain transaction timed out after 50ms")
        ));
    }

    #[test]
    fn candidates_skip_a_deprecated_signer_colliding_with_an_escrow_party() {
        let secp = Secp256k1::new();
        let mut rng = rand::thread_rng();
        let seller = Keypair::new(&secp, &mut rng);
        let buyer = Keypair::new(&secp, &mut rng);
        let arbiter = Keypair::new(&secp, &mut rng);
        let signer = Keypair::new(&secp, &mut rng);

        let contract = EscrowContract::new(
            EscrowOptions {
                seller: seller.x_only_public_key().0,
                buyer: buyer.x_only_public_key().0,
                arbiter: arbiter.x_only_public_key().0,
                server: signer.x_only_public_key().0,
                unilateral_exit_delay: bitcoin::Sequence(512),
            },
            Network::Regtest,
        )
        .unwrap();

        // The buyer picked a key the server advertises as a deprecated signer.
        let candidates = EscrowClient::candidate_contracts(
            &contract,
            signer.x_only_public_key().0,
            &[deprecated_signer(buyer.public_key())],
        );

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].script_pubkey(), contract.script_pubkey());
    }

    #[test]
    fn candidates_cover_every_collision_free_server_key() {
        let secp = Secp256k1::new();
        let mut rng = rand::thread_rng();
        let seller = Keypair::new(&secp, &mut rng);
        let buyer = Keypair::new(&secp, &mut rng);
        let arbiter = Keypair::new(&secp, &mut rng);
        let signer = Keypair::new(&secp, &mut rng);
        let old_signer = Keypair::new(&secp, &mut rng);

        let contract = EscrowContract::new(
            EscrowOptions {
                seller: seller.x_only_public_key().0,
                buyer: buyer.x_only_public_key().0,
                arbiter: arbiter.x_only_public_key().0,
                server: signer.x_only_public_key().0,
                unilateral_exit_delay: bitcoin::Sequence(512),
            },
            Network::Regtest,
        )
        .unwrap();

        let candidates = EscrowClient::candidate_contracts(
            &contract,
            signer.x_only_public_key().0,
            &[deprecated_signer(old_signer.public_key())],
        );

        assert_eq!(candidates.len(), 2);
    }

    fn indexer_vtxo(vout: u32, script: ScriptBuf) -> server::VirtualTxOutPoint {
        server::VirtualTxOutPoint {
            outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), vout),
            created_at: 0,
            expires_at: 0,
            amount: bitcoin::Amount::from_sat(50_000),
            script,
            is_preconfirmed: false,
            is_swept: false,
            is_unrolled: false,
            is_spent: false,
            spent_by: None,
            commitment_txids: Vec::new(),
            settled_by: None,
            ark_txid: None,
            assets: Vec::new(),
            depth: 0,
        }
    }

    #[test]
    fn vtxos_paying_another_script_are_not_the_escrows() {
        let secp = Secp256k1::new();
        let mut rng = rand::thread_rng();
        let [seller, buyer, arbiter, signer, old_signer] =
            std::array::from_fn(|_| Keypair::new(&secp, &mut rng));

        let contract = EscrowContract::new(
            EscrowOptions {
                seller: seller.x_only_public_key().0,
                buyer: buyer.x_only_public_key().0,
                arbiter: arbiter.x_only_public_key().0,
                server: signer.x_only_public_key().0,
                unilateral_exit_delay: bitcoin::Sequence(512),
            },
            Network::Regtest,
        )
        .unwrap();
        let candidates = EscrowClient::candidate_contracts(
            &contract,
            signer.x_only_public_key().0,
            &[deprecated_signer(old_signer.public_key())],
        );
        let foreign = ScriptBuf::new_p2tr(&secp, seller.x_only_public_key().0, None);

        let kept = EscrowClient::retain_candidate_vtxos(
            vec![
                indexer_vtxo(0, candidates[0].script_pubkey()),
                indexer_vtxo(1, foreign),
                indexer_vtxo(2, candidates[1].script_pubkey()),
            ],
            &candidates,
        );

        let vouts = kept.iter().map(|v| v.outpoint.vout).collect::<Vec<_>>();
        assert_eq!(vouts, vec![0, 2]);
    }
}
