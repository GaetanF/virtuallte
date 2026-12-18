#ifndef UE_ENGINE_CONTEXT_H
#define UE_ENGINE_CONTEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../runtime/ue_instance_config.h"
#include "ue_forbidden.h"
#include "ue_mm.h"
#include "ue_nas_decode.h"
#include "ue_nas_encode.h"
#include "ue_nas_security.h"
#include "ue_qos.h"
#include "ue_ran_transport.h"
#include "ue_rrc.h"
#include "ue_sm.h"
#include "ue_sm_backoff.h"
#include "ue_types.h"
#include "ue_up.h"

/*
 * RRC connection state. Tracks whether an RRC connection is established
 * with the gNB.
 */
enum ue_rrc_state {
    UE_RRC_IDLE = 0,          /* no RRC connection */
    UE_RRC_SETUP_REQUESTED,   /* RRCSetupRequest sent, awaiting RRCSetup */
    UE_RRC_CONNECTED,         /* RRC connection established */
};

/*
 * One PDU session the UE keeps a profile of. `desired_active` is written
 * only by a command of the host (ue_engine_set_desired), never by
 * the network, by a back-off or by the recovery: a session released by the
 * network keeps it (unless it lapses, below), one the host deactivated
 * clears it, and only what
 * desired_active holds is ever established again by the UE. intent_seq counts
 * the host's commands; attempt_seq is the intent_seq an establishment
 * attempt started under, so that the result of an attempt the host has since
 * overruled is told apart and never writes desired_active.
 * (+CGATT=0 writes the attach wish, mm.host_attach_wanted, and no
 * desired_active.)
 * wish_lapses: the wish was written by a host that recovers its session
 * itself (the MBIM host's CONNECT): it holds for one session. The session's
 * end, whatever ended it, and the failure of an establishment made under it
 * (a reject, T3580, the radio switched off) end the wish too, so nothing is
 * established again for it, whatever [data] auto_reconnect says. The next
 * command of any host writes the flag again with the wish (the AT and
 * control-socket ones clear it): the last writer owns the wish.
 */
struct ue_session_profile {
    char dnn[64];
    uint8_t sst;
    char pdu_type[16];
    bool desired_active;
    bool wish_lapses;
    uint32_t intent_seq;
    uint32_t attempt_seq;
    /* The UE's own back-off after a reject the network gave no timer for
     * (the host's and the IMS one's never delay each other). */
    struct ue_bo_impl impl;
};

struct usim_state;

struct ue_context {
    uint32_t ue_id;
    bool running;
    bool radio_on;
    bool sim_ready;
    /* The durable USIM state (ue_usim_state.h), opened and owned by the
     * state bridge; NULL while it is not open, and then mm.usim_refused
     * holds every registration back (S3-5d). Every Authentication Request
     * is checked on it and recorded in it before it is answered (NR1b-2);
     * without it none is answered. Not thread-safe: the engine thread
     * only. */
    struct usim_state *usim;

    struct ue_instance_config cfg;
    /*
     * Home PLMN: from the SIM (IMSI and its MNC length), unset without a
     * SIM. It names the home network in the SUCI. Serving PLMN: the network
     * the UE attaches through ([network] mcc/mnc). It names the serving
     * network in 5G-AKA, and is the registered PLMN while registered. The
     * home PLMN is never taken from the serving PLMN, nor the reverse.
     */
    struct ue_plmn home_plmn;
    struct ue_plmn serving_plmn;
    struct ue_mm_ctx mm;
    struct ue_sm_ctx sm;
    /* The internal IMS PDU session (SMS over IMS, voice): not exposed to the
     * host, run by the same 5GSM state machine as the host's own, on its
     * own PSI, PTI, timers and generation. IP packets are produced and
     * consumed in userspace by ims_service and routed over the RLS DATA
     * path on sm_ims.psi. */
    struct ue_sm_ctx sm_ims;
    /* The 5GSM back-off timers by normative scope (T3396, T3584, T3585 of
     * the network, and the UE's own). Only its generation is in the engine's
     * progress mark. */
    struct ue_sm_backoffs backoffs;
    /* The instance's draw for the jitter of the UE's own back-off (seeded
     * from entropy at init; no state shared between instances). The back-off
     * itself is per session profile (prof[].impl). */
    uint64_t bo_rng;
    uint8_t bo_plmn[3];      /* the serving PLMN the implementation back-off
                              * was last judged under, 0 when none */
    /* The QoS of each PDU session as the network signalled it (QoS rules,
     * their packet filters, QoS flow descriptions), indexed by
     * UE_QOS_CTX_HOST / UE_QOS_CTX_IMS. Not in the engine's progress mark:
     * qos_gen counts the committed changes of either model, and only it is
     * published. */
    struct ue_qos_model qos[UE_QOS_CTX_COUNT];
    uint32_t qos_gen;
    /*
     * What the QoS operations of one message are parsed into and applied on:
     * a working copy of a model and the parsed operations (16 rules of
     * 4.4 KB: about 75 KB, never on the stack). One message is handled at a
     * time, on the engine thread; nothing in it outlives that handling.
     */
    struct {
        struct ue_qos_model work;
        struct ue_qos_rule_op rops[UE_QOS_MAX_RULES];
        struct ue_qos_flow_op fops[UE_QOS_MAX_FLOWS];
    } qos_scratch;
    /*
     * The modification request a QoS command or an Establishment Accept
     * leaves to send after its COMPLETE (§6.3.2.4: delete the faulty QoS
     * rules, flow descriptions, filters), per context: the repair lists of
     * the committed message and the session generation they were found in,
     * so that one for a session that has ended is never sent. `pending` is
     * a repair not handed over yet: the engine's tick hands it to the
     * context's UE-requested modification procedure (ue_sm_request_modify)
     * when that is idle, and builds the request's content (what T3581
     * retransmits unchanged) into `content`, which outlives the procedure;
     * once handed over it is the procedure's and `pending` is false, so a
     * repair is never asked for twice and none is retried after the
     * procedure ends (an answer, an abort or the fifth T3581 expiry).
     * [0] host, [1] IMS.
     */
    struct {
        bool pending;
        uint32_t session_gen;
        struct ue_qos_result res;
        struct ue_sm_mod_content content;
    } qos_repair[UE_QOS_CTX_COUNT];
    /* The last PDU SESSION MODIFICATION COMMAND each context answered with an
     * assigned PTI (§7.3.1 a): a command with the same PSI and PTI again is
     * a network retransmission and is answered the same way. kind 0 = none,
     * 1 = COMPLETE, 2 = COMMAND REJECT with `cause`. */
    struct {
        uint8_t psi, pti, kind, cause;
    } last_mod[UE_QOS_CTX_COUNT];
    /* Forbidden tracking areas and PLMNs; in memory only. */
    struct ue_forbidden forbidden;
    /* The forbidden serving PLMN was reported (once, on the edge). */
    bool forbidden_plmn_noted;
    /*
     * The session profiles: [0] the host's data session, [1] the internal
     * IMS one (same index as the 5GSM contexts, UE_SESS_INTERNET /
     * UE_SESS_IMS). A profile is what the UE keeps across the loss of its
     * session (DNN, S-NSSAI, PDU session type), what was wished for it and
     * the UE's own back-off. SM's connect/disconnect flags are one-shot
     * (cleared when MM is not registered or once a procedure ends), so
     * nothing is established again from them: the wish is desired_active
     * of the profile. True at boot for the host (an autonomous data
     * session), false for the IMS one until IMS asks for it.
     */
    struct ue_session_profile prof[2];
    /* The two things the IMS profile's wish is made of (both set by the
     * configuration side, never by a network result): IMS is enabled, and an
     * APN context of type IMS is configured. */
    bool ims_enabled, ims_context;
    /* Data switched off by the operator (the ctl command), not by the host:
     * the host's session is released and none is established until it is
     * switched on again; the registration stays. */
    bool admin_data_off;

    /* User plane data path (target: real IP traffic) */
    struct ue_up_ctx up;

    /* RAN transport toward gNB (target: real RLS/UDP) */
    struct ue_ran_transport_ctx ran;
    /* ran.serving_epoch last acted on by the engine tick. */
    uint32_t ran_serving_epoch_seen;
    bool ran_had_serving_cell;   /* at ran_serving_epoch_seen */
    int ran_serving_cell_id_seen;   /* its cell id and gNB STI, when there */
    uint64_t ran_serving_sti_seen;  /* was one */

    /* RRC connection state */
    enum ue_rrc_state rrc_state;
    uint64_t rrc_setup_request_ms;  /* timestamp of last RRCSetupRequest */
    /* +1 per local release of N1, +1 per RRCSetupRequest sent and +1 per
     * RRCSetup accepted (so +2 per RRC establishment): what a late event of
     * an older connection is told apart by. */
    uint32_t rrc_gen;
    /* Dedicated downlink dropped for arriving outside an RRC connection. */
    uint64_t dl_dcch_stale;
    /* PCCH Paging messages, each counted once: with a record for this UE's
     * current 5G-S-TMSI (matched), with records and none for it, which
     * includes a UE that stores no 5G-GUTI (ignored_other), and not
     * decodable (malformed). A message is not counted per record. */
    uint64_t paging_matched;
    uint64_t paging_ignored_other;
    uint64_t paging_malformed;
    /* PCCH Paging messages received from a gNB that is not the serving one
     * (or with no serving cell): acted on and counted as nothing else. */
    uint64_t paging_other_cell;
    /* Of the matched pagings: one that started a procedure (a service
     * request, or the registration update of REGISTERED.ATTEMPTING-
     * REGISTRATION-UPDATE), and one that started none (5GMM-CONNECTED or
     * a connection being set up, a procedure already running, a substate
     * that does not answer, a refusal of 5GMM). */
    uint64_t paging_answered;
    uint64_t paging_unanswered;
    /* The registration update the engine started on a paging, whose RRC
     * setup is still to be made: its establishment cause is mt-Access. */
    bool paging_reg_pending;
    /* The registration update running answers a paging: its RRC setup was
     * made for it, and so is each retry of that setup (mt-Access). Set at
     * the first setup, cleared when the procedure is no longer a
     * registration. */
    bool reg_answers_paging;
    /* rrc_gen when the request that answers paging (a service request, or
     * a registration update) is sent: the user plane of a session the
     * network sets up is expected from its downlink data, on this
     * connection only. */
    uint32_t up_expect_gen;
    /* The RLS link identity was renewed by a local release of N1: no
     * RRCSetupRequest until the serving cell has acknowledged twice the
     * heartbeats counted from sti_ack_base (ran.hb_ack_seq). Counters only,
     * never a time. */
    bool sti_ack_wait;
    uint32_t sti_ack_base;
    /* How many times the link identity was renewed (status only). */
    uint32_t sti_renewals;
    /* Cells the UE treats as barred (24501.txt:5182, TS 38.304 barred cell
     * rule), by gNB STI, until the engine time given: the transport's
     * selection leaves them out. In RAM only. */
    struct { uint64_t sti; uint64_t until_ms; } cell_bar[4];
    uint8_t cell_bar_n;
    /* The transport state the current tick read once (engine_real_tick):
     * every decision of the tick reads this, never the live state, so one
     * tick sees one link. Outside a tick it is the last sample. */
    enum ue_ran_transport_state tick_link;
    /* The transport's LOST state was acted on (an effective radio link
     * failure, once per loss); cleared when the state leaves LOST. */
    bool ran_lost_seen;

    /*
     * The tracking area code each gNB broadcast for the serving PLMN in its
     * SIB1, by gNB STI (the cell id is reallocated after a loss, the STI is
     * not). Small and replaced round-robin; only what a SIB1 said.
     */
#define UE_ENGINE_TAC_CELLS 8
    struct {
        uint64_t sti;
        uint32_t tac;
        bool valid;
    } sib1_tac[UE_ENGINE_TAC_CELLS];
    unsigned sib1_tac_next;
    /* The TAI (PLMN + TAC) the registration area was last checked for: a
     * check fires the mobility update only when it changes (a TAI, not a
     * SIB1 repetition: the update in flight is aborted by every trigger). */
    bool tai_checked_valid;
    uint8_t tai_checked_plmn[3];
    uint32_t tai_checked_tac;
    /* The link failed while RRC was CONNECTED ("RRC Connection failure" of
     * §5.5.1.3.2 f, §5.6.1.1 i, j): what the return of coverage starts
     * reads it, once (engine_on_cell_back). */
    bool ll_failure_while_connected;
    /* The PDU sessions whose user-plane resources were active when the
     * connection failed while RRC was CONNECTED (bit n = PSI n), read before
     * the failure released them: the update of §5.5.1.3.2 f names them in
     * its Uplink data status (24501.txt:8037). A failure that interrupts
     * that update adds its own (the retry is the same update); the update's
     * Accept or Reject, a recovery by service request instead, and radio off
     * clear it. */
    uint16_t up_active_at_ll_failure;
    /* The service request that recovers the connection a failure took
     * (§5.6.1.1 i) was refused by a timer (T3346, T3525) or a forbidden
     * tracking area: it is asked again until it starts or is no longer the
     * way to recover. */
    bool sr_recover_pending;

    /* The engine time of the last tick: a deadline already passed at it is
     * not asked of the caller again (ue_engine_next_deadline). */
    uint64_t last_tick_ms;

    /* Post-RRCSetupComplete tracking (REAL backend) */
    uint64_t rrc_setup_complete_ms;  /* timestamp of RRCSetupComplete sent */
    uint32_t post_setup_pdu_count;   /* PDUs received after RRCSetupComplete */
    bool waiting_core_response;      /* true = waiting for AMF/core response */
    bool no_dl_warned;               /* "no downlink PDU" logged for this window */
    /* An initial NAS message left on this RRC connection: the N1 NAS
     * signalling connection exists, 5GMM-CONNECTED (TS 24.501 §5.3.1.1). */
    bool n1_connected;
    /* An RRCSetup came with no initial NAS message to send: the RRC
     * connection waits for its RRCSetupComplete, which the next initial
     * NAS message completes (its transaction id). */
    bool rrc_setup_unanswered;
    /* The service request running (§5.6.1): the PDU sessions its Uplink
     * data status IE asks the user plane of (bit n = PSI n, §9.11.3.57),
     * none when it carries no such IE. */
    bool sr_has_ul_data;
    /* The request running started in 5GMM-CONNECTED (ue_mm sr_from_connected
     * at its start): its abort leaves the data it asked for to the next
     * data (§5.6.1.7 a). */
    bool sr_from_connected;
    uint16_t sr_ul_data_psis;
    uint8_t rrc_setup_tx_id;
    /* The establishment cause of the next RRCSetupRequest, set by whoever
     * wants the connection (TS 24.501 §4.5.6); 0 when none was set, and
     * mo-Signalling is used. Reset once the request is made. */
    enum ue_rrc_est_cause rrc_pending_cause;
    /* The last RRCSetupRequest carried ng-5G-S-TMSI-Part1: the
     * RRCSetupComplete of its RRC setup carries ng-5G-S-TMSI-Part2, the
     * leftmost 9 bits of that 5G-S-TMSI (TS 38.331 §5.3.3.4). */
    bool rrc_s_tmsi_part1_sent;
    uint16_t rrc_s_tmsi_part2;
    /* Secure exchange of NAS messages is established on this N1 connection
     * (TS 24.501 §4.4.2.5): set by the first downlink on it that passed an
     * integrity check (a Security Mode Command accepted, or a message
     * verified with the current 5G NAS security context); cleared when the
     * connection is released, locally or by the network, and at radio off.
     * From then on the UE processes no downlink that did not pass the
     * integrity check (§4.4.4.2, 24501.txt:1111). */
    bool secure_exchange_established;
    /* An uplink was not sent because the UL NAS COUNT is at its wrap
     * (§4.4.3.5): the tick releases N1 locally and deletes the ngKSI of
     * the current 5G NAS security context, before any other uplink. */
    bool nas_count_wrap_pending;
    /* The user plane was active at the last engine tick: its becoming
     * active is told to 5GMM once. */
    bool up_active_seen;
    /* A de-registration (and then an attach) the host asked for, taken by
     * the next engine tick at the engine's time: T3521 starts on it. */
    bool host_dereg_pending, host_attach_pending;
    /*
     * Authentication is under way on this N1 connection: an Authentication
     * Request arrived at auth_challenge_ms and no Security Mode Command,
     * Registration Accept, Reject or Authentication Reject has ended it.
     * It stands for T3516 (30 s from the challenge), which the UE does not
     * run as a timer: a condition only, no deadline. T3520 (15 s from an
     * Authentication Failure) is a timer of MM (ue_mm_timers).
     */
    bool auth_challenge_open;
    uint64_t auth_challenge_ms;

    /*
     * The 5G AKA challenge the UE answered, kept in the volatile memory of
     * the ME (TS 24.501 §5.4.1.3.3, 24501.txt:5076): the RAND with its
     * RES*, so that an identical Authentication Request is answered with
     * the stored RES* and the USIM is not asked again. Set only once the
     * challenge is accepted and recorded in the USIM state, just before its
     * Authentication Response is sent (design §9.8, steps 4 to 6), and
     * given again only while its partial context is still the non-current
     * one; deleted when an Authentication Failure is sent (§5.4.1.3.6), on the
     * accepted messages and the events of §5.4.1.3.3 a-d, and on T3516's
     * expiry (auth_challenge_ms + 30 s: the one clock of T3516, started when
     * a RAND goes to the USIM, not by a stored answer). The AUTN and ngKSI are kept with the RAND: the
     * stored answer is for that authentication context only, never for the
     * RAND alone.
     */
    struct {
        bool valid;
        /* The challenge was valid but the USIM state did not record it
         * (design §9.8, step 4): no RES* is kept, and a retransmission of
         * it is not answered. */
        bool refused;
        uint8_t rand[16];
        uint8_t autn[16];
        bool has_ngksi;
        uint8_t ngksi;
        uint8_t res_star[16];
        /* nas_sec_gen when the answer was kept: the partial context it
         * belongs to is still the non-current one while it is unchanged. */
        uint32_t sec_gen;
    } auth_stored;
    /* Challenges refused because their RAND is in the USIM state's ring of
     * accepted RANDs while their SQN is fresh (design §9.8). */
    uint32_t auth_rand_seen_refused;

    /* NAS security context (REAL backend) */
    struct ue_nas_security_ctx nas_sec;
    struct ue_nas_security_ctx nas_sec_non_current;
    bool nas_sec_non_current_valid;

    /* Last protected DL NAS envelope (for SMC replay handling) */
    bool dl_sec_hdr_valid;
    uint8_t dl_sec_hdr_sht;
    uint32_t dl_sec_hdr_mac;
    uint8_t dl_sec_hdr_sqn;

    /* Last processed Security Mode Command fingerprint */
    bool smc_last_valid;
    uint32_t smc_last_mac;
    uint8_t smc_last_sqn;
    uint8_t smc_last_algs;
    uint8_t smc_last_ngksi;
    uint8_t smc_last_inner[256];
    size_t smc_last_inner_len;
    uint8_t smc_last_payload[256];
    size_t smc_last_payload_len;

    /* Bumped each time a 5G NAS security context is taken into use or
     * deleted: names, with the ngKSI, the context a message came under. */
    uint32_t nas_sec_gen;

    /*
     * The Registration Accept taken last, acknowledged with a Registration
     * Complete on this N1 signalling connection: the AMF retransmits it on
     * T3550's expiry, at most four times (§5.5.1.2.8 c, §5.5.1.3.8 c).
     * Kept as its length and digest (the plain message), its registration
     * result, the security context it came under (ngKSI, nas_sec_gen) and
     * the registration it answered (mm.registration_attempt_id). Forgotten
     * when the connection ends, when any other 5GMM message of the network
     * arrives (a common procedure, a Service Accept or Reject, a
     * de-registration), when a service request starts, and with the next
     * Accept taken.
     */
    struct ue_reg_accept_taken {
        bool valid;
        uint8_t acks_left;
        uint8_t ngksi;
        uint8_t result;
        uint16_t len;
        uint32_t digest;
        uint32_t sec_gen;
        uint32_t reg_attempt_id;
    } reg_accept_taken;

    /* Stored 5G-GUTI (raw 5GS mobile identity value from Registration Accept).
     * When valid, replayed as the mobile identity in later Registration
     * Requests instead of the SUCI. */
    uint8_t guti[16];
    size_t guti_len;

    /* ngKSI assigned by the network (Authentication Request), reused in
     * subsequent (mobility/periodic) Registration Requests. */
    uint8_t reg_ngksi;
    bool reg_ngksi_valid;
    /* The initial Registration Request of the current N1 signalling
     * connection, as sent (valid while RRC stays connected). */
    bool initial_reg_valid;
    uint8_t initial_reg_ngksi;
    struct ue_nas_reg_req_opts initial_reg_opts;
    /* The PDU sessions the Registration Request that waits for its Accept
     * gave in its Uplink data status IE (§5.5.1.3.2): the Accept's PDU
     * session reactivation result is read against them. */
    uint16_t reg_ul_data_psis;
    /* The ngKSI the last Registration Request carried: 7 when it was sent
     * with no valid 5G NAS security context. */
    uint8_t reg_sent_ngksi;

    /* 5GS tracking area identity list of the last Registration Accept
     * (raw §9.11.3.9 value). */
    bool tai_list_valid;
    uint8_t tai_list[NAS_TAI_LIST_MAX];
    uint8_t tai_list_len;

    /* The P-CSCF and addresses the IMS session's accept gave (sm_ims is
     * its 5GSM context). */
    bool ims_has_pcscf;
    uint8_t ims_pcscf_ipv4[4];          /* the first of the list */
    uint8_t ims_pcscf_n;                /* IPv4 P-CSCF addresses held */
    uint8_t ims_pcscf_list[NAS_PCSCF_MAX][4];
    /* Counts the changes of the P-CSCF the IMS service is given. */
    uint32_t ims_pcscf_gen;
    struct ue_engine_runtime_ip ims_ip;

    /* Ends of the PDU sessions (engine_drop_session), published in the
     * snapshot: per kind, a count, and the last end's reason (enum
     * ue_drop_reason); its 5GSM cause (0 = none) is the context's
     * release_cause. Each context counts its own sessions only. */
    uint32_t host_session_gen;
    uint32_t ims_session_gen;
    /* The 5GMM triple the snapshot last saw, and the count of its changes
     * (snapshot mm_gen). host_ip_gen counts the changes of the host
     * session's address configuration (snapshot host_ip_gen). */
    struct {
        bool seen;
        enum ue_mm_state state;
        enum ue_mm_substate substate;
        enum ue_5gs_update_status update_status;
    } mm_seen;
    uint32_t mm_gen;
    uint32_t host_ip_gen;
    uint8_t host_release_reason;
    uint8_t ims_release_reason;
    /* The 5GSM cause (0 = none) the host's last counted session ended with:
     * written with host_session_gen, so a later refused establishment
     * (which overwrites sm.release_cause) does not change it. */
    uint8_t host_end_cause;
    /* Why that session ended (enum ue_drop_reason), written with it. */
    uint8_t host_end_reason;

    /* The PSI and PTI of the last Release Command each context completed
     * with an assigned PTI (0 = none): a command with the same pair again is
     * a network retransmission (TS 24.501 §7.3.1 b). [0] host, [1] IMS. */
    struct {
        uint8_t psi;
        uint8_t pti;
    } last_release[2];

    struct ue_engine_snapshot snapshot;
    uint32_t changed_flags;
};

int ue_context_init_from_config(struct ue_context *ctx,
                                uint32_t ue_id,
                                const struct ue_instance_config *cfg);
void ue_context_refresh_snapshot(struct ue_context *ctx);

#endif
