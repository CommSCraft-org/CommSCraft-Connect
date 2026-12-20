# Security rules and their regression tests

> **Last reviewed:** 2026-12-13 · **Last updated:** 2026-12-20 · **Change:** minor (SR-85: DTLS-SRTP between CommSCraft clients)

Every rule in [`security.md`](security.md) (table *Rules and where they are enforced*) has a
stable ID `SR-nn`; this matrix maps it to the regression tests that hold it, what they expect –
including the negative cases, the hostile or forbidden input that must fail – and the CI job
that runs them. A test is named `<crate>::<function>` (in `crates/<crate>` or `apps/<crate>`).

**CI jobs:** `rust` runs `cargo test` and Clippy (workflow `ci`); `docs` runs the repository
checks (`ci`); `advisories` runs `cargo audit` (`ci`); `fuzz` runs the six fuzz targets
(workflow `fuzz`); `native-components` compares bundled native sources with upstream.

**Keeping it current:** the `docs` job runs `scripts/check_security_tests.py`: every `SR-nn` of
`security.md` must have a row here with the same rule name, and every test named here must exist.
A new rule gets the next free ID (IDs are never reused or renumbered) and a row in the same pull
request; a removed or renamed test fails the check until the row is updated.

| ID | Rule | Regression tests | Expected outcome and negative cases | CI |
|---|---|---|---|---|
| SR-01 | Bounded input | `sip-msg::hostile_framing_is_rejected`<br>`psom::string_limits`<br>`psom::reader_bounds`<br>`abs::hostile_files_are_refused` | Oversized messages, header counts, lengths and blocks are refused with an error; nothing is allocated past the limit | rust |
| SR-02 | Fail closed | `sip-msg::hostile_framing_is_rejected`<br>`sip-msg::identity_headers_must_be_unique_and_well_formed`<br>`sipae::hostile_challenges_are_refused` | Two Content-Length fields, duplicate From/To/Call-ID/CSeq and duplicate auth parameters are errors, not guesses | rust |
| SR-03 | Poison on stream errors | `sip-msg::decoder_is_poisoned_after_an_error` | After a framing error every further chunk is refused | rust |
| SR-04 | No injection | `sip-msg::serializer_refuses_injection`<br>`dlx::request_is_wrapped_and_escaped` | CR, LF, control characters, quotes and angle brackets in values are refused or escaped | rust |
| SR-05 | Authenticated before trusted | `register::unauthenticated_success_is_refused`<br>`register::forged_final_response_is_dropped_and_times_out`<br>`sipae::verify_establishes_and_rejects_tampering_and_replays` | An unsigned or forged 200 OK never signs in; tampered and replayed signatures fail | rust |
| SR-06 | Know what the signature covers | `register::expiry_comes_from_the_signed_header`<br>`register::signed_redirect_to_home_pool` | Only values inside the signed buffer are used | rust |
| SR-07 | Transactions are bound | `register::stray_responses_are_ignored`<br>`register::forged_or_foreign_notifies_are_dropped` | Responses and NOTIFYs of other transactions or dialogs are dropped | rust |
| SR-08 | No downgrade | `sipae::downgrade_below_version_3_is_refused`<br>`ntlm::flag_choice_follows_the_policy` | Protocol versions and NTLM flags below the policy are refused | rust |
| SR-09 | Constant-time comparison | `ntlm::modern_authenticate_with_mic`<br>`sipae::verify_establishes_and_rejects_tampering_and_replays` | MICs and signatures verify; a changed one fails (the comparison itself is constant-time by construction, not by measurement) | rust |
| SR-10 | Secrets wiped, never printed | `sipae::keys_are_not_printed` | Debug output of keys and passwords shows no secret | rust |
| SR-11 | Randomness from the OS | `net::os_random_works`<br>`sip-identity::rejects_invalid_epid` | The OS generator answers; malformed endpoint IDs are refused | rust |
| SR-12 | No panics | – | Clippy denies unwrap, expect, panic, indexing; the fuzz targets end without a crash | rust (clippy), fuzz |
| SR-13 | Bounded XML | `xml::dtd_and_entities_are_refused`<br>`xml::limits_hold`<br>`xml::mutated_documents_never_panic` | DTDs and entities are refused; depth, attribute and size limits hold | rust |
| SR-14 | Provisioned values are input too | `provisioning::hostile_values_are_dropped`<br>`provisioning::server_configuration_is_validated`<br>`provisioning::container_manifest_bounds` | Hostile provisioned values are dropped, not used | rust |
| SR-15 | Trust across domains only within the organisation | `client::trust_is_kept_per_account`<br>`client::the_trust_file_does_not_follow_symbolic_links`<br>`commscraft::the_trust_question_waits_for_the_users_answer` | Trust is per account, asked first, and not read through a symbolic link | rust |
| SR-16 | Discovery without secrets | `discovery::redirects_are_bounded_and_checked`<br>`discovery::https_only_by_default_and_internal_first`<br>`url::domain_membership` | Redirects outside the SIP domain are refused; plain HTTP only by explicit choice | rust |
| SR-17 | DNS as a hint only | `net::spoofed_or_broken_answers_are_refused`<br>`net::mutated_answers_never_panic` | Spoofed or broken DNS answers are refused | rust |
| SR-18 | SIP compression | `sipcomp::malformed_streams`<br>`sipcomp::oversized_packet`<br>`sipcomp::inconsistent_flags` | Malformed or oversized compressed data is refused | rust |
| SR-19 | Desktop notifications | `commscraft::seen_needs_the_conversation_in_front`<br>`client::notifications_rate_limited` | Notifications are rate-limited; partial: the text cleaning is covered under SR-77 | rust |
| SR-20 | Meeting recording | `conf::meeting_recording`<br>`session::meeting_recording_is_announced_to_the_focus`<br>`client::wav_file_with_mixed_microphone` | Recording is announced to the focus; the file is new and bounded | rust |
| SR-21 | Spell checking | `ui::words_and_misspelled_ones` | Words are checked locally; partial: the dictionary size bound has no test of its own | rust |
| SR-22 | Screen sharing | `client::screen_size_keeps_the_aspect`<br>`sdp::screen_viewer_offer` | Frame sizes are bounded and the offer only what is shared; partial | rust |
| SR-23 | Event queues | `client::places_are_bounded_and_given_back`<br>`client::content_state_is_bounded` | Queues and states stay within their limits | rust |
| SR-24 | Meeting content state | `client::content_state_is_bounded` | The content state is bounded | rust |
| SR-25 | UCWA tokens | `client::the_token_stays_with_its_issuer_and_the_own_domain`<br>`ucwa::links_stay_on_the_service` | A token goes only to its issuer in the own domain; links leaving the service are refused | rust |
| SR-26 | Notification area icon | `commscraft::menu_ids_map_to_choices` | Only the known menu IDs act; partial | rust |
| SR-27 | Flatpak devices | – | Manifest permissions are reviewed in the pull request; no automated test | uncovered |
| SR-28 | Native components | – | A newer Kerberos release fails the check | native-components |
| SR-29 | Strict HTTP | `net::refuses_ambiguous_or_broken_responses`<br>`net::caller_limit_on_every_layer` | Ambiguous framing and responses over the limit are refused | rust |
| SR-30 | Verified TLS | `net::verified_tls_round_trip`<br>`net::certificate_problems_fail_closed`<br>`net::tests::post_quantum_groups_come_first`<br>`net::hybrid_post_quantum_key_exchange_when_the_server_offers_it` | Certificate problems end the connection; a hybrid post-quantum group is negotiated when the server offers one, a classical group with a classical-only server | rust |
| SR-31 | OS randomness, fail closed | `net::os_random_works` | The OS generator is used; a failure is an error | rust |
| SR-32 | Owner-only network use | – | Process rule: network commands run only on the owner's command; no automated test | uncovered (process) |
| SR-33 | Display data is neutralised | `presence::hostile_presence_data_is_neutralised`<br>`presence::hostile_input` | Control and bidi characters and malformed SIP URIs are removed or refused | rust |
| SR-34 | Messaging | `im::html_bounds`<br>`ews::hostile_answers`<br>`ews::an_entry_body_is_read_as_bounded_text` | Message bodies are bounded and hostile answers refused | rust |
| SR-35 | Reversible actions on real accounts | `session::reset_status_removes_the_manual_state`<br>`session::own_status_with_version_conflict` | A set status can be reset; a version conflict is resolved, not overwritten | rust |
| SR-36 | Credentials only to the user's servers over HTTPS | `client::password_grant_consent_is_per_account_and_host`<br>`client::the_token_stays_with_its_issuer_and_the_own_domain`<br>`register::credentials_for_a_form` | Credentials go only to hosts the user's domain or consent allows | rust |
| SR-37 | Conferences only on the user's command | `session::dialed_out_foreign_focus_is_not_joined` | A meeting is not joined without the user | rust |
| SR-38 | Audio devices behind one adapter | `audio-alsa::configuration_is_checked`<br>`audio-devices::hostile_names_are_refused` | Device configuration and names are checked | rust |
| SR-39 | Media authenticated before use | `srtp::profile_replay_and_rollover`<br>`srtp::rejects_malformed_input`<br>`srtp::srtcp_index_is_never_reused` | Replayed, tampered or malformed packets are dropped | rust |
| SR-40 | No silent plaintext media | `sdp::ssrtp_offer_and_answers`<br>`session::plaintext_answer_is_refused`<br>`client::plaintext_media_needs_the_users_yes` | A plaintext answer is refused unless the user said yes | rust |
| SR-41 | STUN integrity first | `stun::tampering_is_detected`<br>`stun::rfc5769_vectors_verify`<br>`stun::hostile_messages` | A message fails before use when its integrity or fingerprint is wrong | rust |
| SR-42 | Devices only during a call | `ui::camera_preview_only_on_the_video_page` | The camera is opened only where it is used; partial | rust |
| SR-43 | Media sockets accept only known peers | `call-media::strangers_are_ignored` | Packets from unknown addresses are ignored | rust |
| SR-44 | No traffic to this host or the local link | `ice-agent::loopback_and_link_local_remotes_ignored` | Loopback and link-local candidates of the peer are ignored | rust |
| SR-45 | Bounded TCP relay buffer | `call-media::tcp_write_buffer_bounded` | The write buffer stops at its limit | rust |
| SR-46 | Decoded picture size is bounded | `video-ffmpeg::oversized_pictures_are_refused_before_allocation`<br>`video-ffmpeg::decoder_hostile_input` | Oversized pictures are refused before memory is allocated | rust |
| SR-47 | CI cannot change the repository | – | Every workflow has read-only permissions and no persisted credentials | docs (check_workflows.py) |
| SR-48 | CI runs only the action code reviewed | – | Every action is pinned to a full commit SHA | docs (check_workflows.py) |
| SR-49 | Sound files are untrusted | `tones::hostile_files`<br>`tones::the_approved_sound_pack` | Hostile WAV files are refused; the pack matches its checksums | rust, docs (SHA256SUMS) |
| SR-50 | Media authenticated before decoding | `media::order_and_authentication`<br>`media::lasting_hole_breaks` | Unauthenticated data never reaches the decoder | rust |
| SR-51 | Calls only by the user | `session::incoming_call_flow`<br>`session::incoming_call_cancel_and_timeout` | An incoming call rings and waits for the user | rust |
| SR-52 | Identity claims only where the routing shows them | `session::incoming_call_on_behalf_of`<br>`sip-msg::identity_headers_must_be_unique_and_well_formed` | Identity headers are unique and well formed; partial: no negative test for a claim on the wrong route | rust |
| SR-53 | Transfers that may cost ask first | `session::declined_transfer`<br>`client::transfer_auto_follow` | A declined transfer ends without a call; partial | rust |
| SR-54 | Unsafe code in two places only | `wayland-activation::tokens_are_checked`<br>`wayland-activation::nothing_tracked_nothing_activated`<br>`video-ffmpeg::decoder_hostile_input` | Tokens are checked before use; plus the native-boundaries check | rust, docs (check_native_boundaries.py) |
| SR-55 | Received video in its own process | `client::confinement_fails_closed`<br>`client::sandbox_keeps_the_users_files_out`<br>`client::syscall_filter_refuses_what_the_decoder_never_needs`<br>`client::embedded_helper_gets_no_socket` | Without the sandbox nothing is decoded; files, sockets and other calls are refused | rust |
| SR-56 | Persistent chat (XCCOS) | `xccos::hostile_input`<br>`xccos::replies_errors_and_timeouts` | Hostile input is refused; replies are bound to their request | rust |
| SR-57 | Meeting content (PSOM) | `psom::frame_malformed`<br>`psom::generic_int_malformed`<br>`psom::string_limits` | Malformed frames and over-long values are refused | rust |
| SR-58 | Shared windows over RDP | `rdp-view::broken_payloads_are_refused`<br>`rdp-view::a_broken_multiparty_pdu_ends_the_session`<br>`rdp-view::control_is_asked_for_and_input_follows_only_when_granted` | Broken PDUs end the session; input only after control is granted | rust |
| SR-59 | Sharing our own screen over RDP | `rdp-share::input_before_control_is_dropped_and_control_can_be_given_and_taken`<br>`rdp-share::frames_wait_for_acknowledgements_but_not_forever` | Input before control is dropped; frames are bounded by acknowledgements | rust |
| SR-60 | Server diagnostics and error reports | `session::diagnostics_and_error_reports`<br>`register::ntlm_diagnostics_and_legacy_mode` | Diagnostics are read as bounded text | rust |
| SR-61 | Contact photos | `commscraft::hostile_or_odd_files_give_no_thumbnail`<br>`client::cache_names_are_one_to_one` | Hostile files give no picture; cache names cannot collide | rust |
| SR-62 | Contact photos over UCWA | `ucwa::links_stay_on_the_service` | Photo links leaving the service are refused | rust |
| SR-63 | Exchange web services | `ews::hostile_answers`<br>`ews::redirects_and_errors`<br>`ews::availability_errors` | Hostile answers and foreign redirects are refused | rust |
| SR-64 | Offline address book | `abs::hostile_files_are_refused`<br>`abs::hostile_delta_files_are_refused`<br>`abs::refused_delta_leaves_the_book_unchanged` | Hostile files are refused and leave the book unchanged | rust |
| SR-65 | Presence visibility from the container manifest | `provisioning::container_manifest_bounds`<br>`session::container_manifest_members_are_set_up` | The manifest is bounded and applied as provisioned | rust |
| SR-66 | Video simulcast and SSRC changes | `media::stream_moves_to_another_ssrc`<br>`client::ssrc_ranges` | Only SSRCs in the negotiated ranges are followed | rust |
| SR-67 | Video FEC | `h264uc::hostile_fec_packets`<br>`h264uc::memory_is_bounded` | Hostile FEC packets are refused; memory stays bounded | rust |
| SR-68 | Responses only to their transaction | `session::responses_match_the_transaction`<br>`register::stray_responses_are_ignored` | A response of another transaction is ignored | rust |
| SR-69 | Bounded retries | `session::conflict_retries_are_bounded`<br>`turn::retransmission` | Retries stop at their limit | rust |
| SR-70 | Untrusted text cannot pose as CLI output | `commscraft-cli::control_sequences_are_escaped`<br>`commscraft-cli::quoted_blocks_cannot_pass_for_cli_lines` | Control sequences are escaped; received text cannot look like our output | rust |
| SR-71 | Connectivity checks authenticated | `ice-agent::incoming_request_validation`<br>`ice-agent::response_validation` | Checks without the right credentials or integrity are ignored | rust |
| SR-72 | Relay credentials stay inside | `avedgea::hostile_or_failed_responses`<br>`session::media_relay_credentials_at_bootstrap` | Relay credentials are only taken from the signed-in session | rust |
| SR-73 | Relay responses authenticated | `turn::security_checks`<br>`turn-bwm::check_response_rules` | Unauthenticated relay responses are dropped | rust |
| SR-74 | Every request answered or dropped | `session::failures_and_refusals` | Unsupported requests get an error answer | rust |
| SR-75 | Hostile-input tests | `sip-msg::mutated_inputs_never_panic`<br>`ntlm::mutated_challenges_never_panic`<br>`xml::mutated_documents_never_panic`<br>`net::mutated_answers_never_panic` | Mutated input ends with an error, never a panic; plus the six fuzz targets | rust, fuzz |
| SR-76 | Minimal, reviewed dependencies | – | Every crate in Cargo.lock is checked against RustSec; builds use --locked | advisories |
| SR-77 | Interface shows only cleaned, bounded text | `ui::invisible_and_control_characters_are_removed`<br>`ui::messages_are_bounded` | Invisible and control characters are removed; message lists are bounded | rust |
| SR-78 | Desktop session adapter | `commscraft::the_file_is_read_only_as_a_bounded_regular_file`<br>`commscraft::round_trip_and_hostile_lines`<br>`client::oversized_configuration_files_are_not_read`<br>`client::kerberos_goes_first_and_a_refusing_host_gets_ntlm_from_then_on`<br>`client::without_a_kerberos_sign_in_nothing_is_sent` | Settings are read bounded, never through a link; hostile lines are skipped; web services get one Kerberos leg, a refusing host only NTLM afterwards, and no token without a Kerberos sign-in | rust |
| SR-79 | Received files | `client::offered_names_become_plain_file_names`<br>`client::existing_files_are_never_overwritten`<br>`client::oversized_files_are_refused`<br>`ft::hostile_messages_are_refused` | Names become plain file names, nothing is overwritten, oversized files are refused | rust |
| SR-84 | Sign-in at a CommsCraft server's identity provider | `oidc::the_request_names_pkce_state_loopback_and_key`<br>`oidc::the_redirect_gives_the_code_only_with_our_state_and_issuer`<br>`oidc::the_browser_request_line`<br>`oidc::rfc4648_vectors`<br>`oidc::form_round_trip`<br>`oidc::rfc9449_thumbprint_and_ath`<br>`oidc::proofs_carry_what_section_4_2_asks_and_verify_with_their_key`<br>`oidc::the_key_survives_the_keyring_and_is_never_printed`<br>`oidc::handshake_headers_name_the_token_and_a_proof_for_the_websocket`<br>`oidc::renewal_comes_early_enough`<br>`oidc::challenge_errors`<br>`oidc::the_endpoints_come_from_a_document_of_the_same_issuer`<br>`oidc::hostile_documents_are_refused`<br>`oidc::rfc7636_appendix_b`<br>`oidc::generated_verifiers_differ_and_have_the_minimum_length`<br>`oidc::round_trip_and_refusals`<br>`oidc::requests_are_form_encoded`<br>`oidc::dpop_tokens_are_taken_and_bearer_tokens_refused`<br>`oidc::errors_nonces_and_polling`<br>`oidc::device_answers`<br>`discovery::reads_the_identity_provider`<br>`net::websocket_handshake_with_a_token`<br>`register::transport_bound_registration`<br>`client::the_loopback_takes_only_our_redirect`<br>`session::hand_over_to_a_new_connection`<br>`client::the_token_goes_only_to_the_users_domain`<br>fuzz target `oidc` | RFC 7636 App. B, RFC 9449 §6.1/§7.1 and RFC 4648 vectors recomputed; proofs verify with their own key; foreign issuers, `http` endpoints, missing S256/ES256, oversized and malformed documents refused; wrong or missing `state`, a second parameter, a foreign `iss`, provider errors end or are ignored as specified; Bearer tokens, tokens over 8 KiB, non-printable tokens, bad lifetimes refused; `use_dpop_nonce` without a usable nonce refused; secrets absent from debug output; a refused handshake gives `Unauthorized(error)` and the headers are made per attempt; a transport-bound REGISTER signs nothing and a challenge fails instead of falling back; stored secrets of other versions, `http` issuers, broken keys or an old password are refused; after a hand-over the session sends over the new registration with the new Via and keeps its GRUU; the web token goes only to the user's SIP domain (no look-alike or foreign host), with a proof for the method and the URL without query, nothing without a sign-in, and a refused token is not retried with another scheme | rust, fuzz |
| SR-85 | DTLS-SRTP between CommSCraft clients | `srtp::rfc7714_srtp_vectors`<br>`srtp::rfc7714_srtcp_vectors`<br>`srtp::rfc6188_prf_and_derived_gcm_contexts`<br>`sdp::dtls_srtp_offer_and_answer`<br>`sdp::fingerprints_parse_strictly`<br>`media::dtls_srtp_waits_for_the_keys`<br>`media::classification`<br>`call_media::two_clients_agree_on_srtp_keys`<br>`call_media::a_foreign_certificate_fails`<br>`call_media::altered_records_give_no_keys`<br>`call_media::keying_material_split_follows_rfc_5764`<br>`call_media::loopback_dtls_srtp`<br>`discovery::dtls_srtp_only_when_announced` | RFC 7714 §16–17 SRTP/SRTCP vectors (AES-128/256-GCM) and the RFC 6188 §7.2 AES-256 PRF vector recomputed; a flipped bit in header, payload or tag, a replay and a tag-only SRTCP packet refused; offer with fingerprint and actpass beside the key, DTLS answer active without key, SDES kept by a peer without DTLS, an `actpass` answer refused; malformed fingerprints refused; no RTP/RTCP before the keys; RFC 7983 classes; two handshakes agree on GCM keys in both directions; a foreign certificate on either side and altered records give no keys and fail; a DTLS answer we did not offer is refused; a loopback call carries encrypted audio after the handshake; the flag counts only when it is exactly `true` | rust |
| SR-83 | SIP over secure WebSocket only to a CommsCraft server in the SIP domain | `discovery::wellknown::tests::reads_the_websocket_endpoint`<br>`discovery::wellknown::tests::refuses_what_it_cannot_trust`<br>`discovery::wellknown::tests::the_url_lies_on_the_sip_domain`<br>`net::sip_over_websocket_round_trip`<br>`net::websocket_without_the_sip_subprotocol_is_refused`<br>`register::the_transport_names_wss_or_tls` | Non-JSON, other versions, `ws://`, IP literals, user info, ports 0 and out of range, queries, CR/LF, hosts outside the SIP domain (also look-alike suffixes), oversized and deeply nested documents are refused; a server without the `sip` subprotocol and a relative path are refused; Via `WSS` and `transport=ws` only over WebSocket | rust |
| SR-82 | VP9/AV1 payloads bounded, SfB video unaffected | `video-payload::*` (7 tests)<br>`video-ffmpeg::vp9_and_av1_round_trip`<br>`sdp::av1_and_vp9_before_h264uc`<br>fuzz target `video_payload` | Truncated, oversized and garbled packets and sequence gaps lose the frame; an SfB answer gives H.264 UC with FEC | rust, fuzz |
| SR-81 | Opus input bounded, SfB codecs unaffected | `video-ffmpeg::opus_round_trip`<br>`media::opus_through_a_registered_coder`<br>`sdp::opus_first_and_the_sfb_codecs_unchanged`<br>`sdp::answer_takes_opus_only_when_we_can` | Empty, oversized and garbage payloads are refused or concealed; without a coder the offer is the SfB one | rust |
| SR-80 | No real servers in development | – | Process rule: tests use loopback or the owner's isolated lab only; no automated test | uncovered (process) |

## Not covered by an automated test

Owner of every item: the maintainer. "Partial" rows above name what their tests do not reach.

| ID | Rule | Why, and how it is held instead |
|---|---|---|
| SR-27 | Flatpak devices | The sandbox permissions are the Flatpak manifest's; changes are reviewed in the pull request. Planned: a check that the manifest's `finish-args` match an allow list. |
| SR-32 | Owner-only network use | A process rule for development; no code path to test. |
| SR-80 | No real servers in development | A process rule: tests use loopback only, interop only the owner's isolated lab. |
| SR-19, SR-21, SR-22, SR-26, SR-42, SR-52, SR-53 | Partial | Named in their rows; each gets a negative test when the code is next changed. |

Rules held by a CI check rather than a test: SR-12 (Clippy lints, fuzzing), SR-28
(`native-components`), SR-47 and SR-48 (`scripts/check_workflows.py`), SR-76 (`cargo audit`,
`--locked`).
