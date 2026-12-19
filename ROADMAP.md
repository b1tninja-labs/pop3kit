# pop3kit roadmap: the obligation matrix and the open decisions

Written 2026-12-12. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust
projects; the row id leads the Obligation cell and the milestone is its heading. `PLAN.md` holds scope and design,
`docs/rfc-map.md` the RFC spine, `docs/sources.md` what was read.

- `[open]` not built; the named test is an `#[ignore]` stub, never deleted, moved to the owning module's tests when the
  row is built.
- `[ok]` the named test exists and passes.

| Milestone | Ends with |
|---|---|
| M1 | the codec, the client session and an in-memory server peer |
| M2 | authentication helpers: SASL mechanisms, APOP, UTF-8 name preparation |
| M3 | pipelining, a streaming server, an I/O driver with TLS |
| M4 | a run against a real server |
| M5 | a server host: `pop3kit-server`, for the mail `smtpkit-server` delivered |

## Order across the mail family

The first use case is hosting an SMTP server (the owner, 2026-12-12). Further rows here start after the `smtpkit` server
path is in place; the first milestone was built alongside it.

## M1: codec and sessions

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `plan.matrix`: every row names a test that exists, open rows are `#[ignore]` stubs and done rows are not | AGENTS.md invariant 1 | `crates/pop3kit/tests/roadmap_rows.rs::every_row_names_a_test_in_the_matching_state` |
| [ok] | `pop3.command.codec`: every command is parsed and written, keywords without regard to case, one SP between arguments | RFC 1939 §3; RFC 1939 §5; RFC 1939 §7 | `crates/pop3kit/tests/codec.rs::every_command_round_trips` |
| [ok] | `pop3.command.limit`: a command line of 255 octets including CRLF is accepted and a longer one is neither parsed nor written | RFC 2449 §4 | `crates/pop3kit/tests/codec.rs::command_line_limit_is_255_octets` |
| [ok] | `pop3.command.syntax`: an unknown keyword, a wrong argument or a forbidden octet is refused | RFC 1939 §3; RFC 1939 §7 | `crates/pop3kit/tests/codec.rs::malformed_commands_are_refused` |
| [ok] | `pop3.command.injection`: a caller value holding CR, LF or NUL is refused before anything is written | AGENTS.md invariant 5 | `crates/pop3kit/tests/codec.rs::injection_in_caller_values_is_refused` |
| [ok] | `pop3.command.secret`: passwords, initial responses and APOP digests do not appear in `Debug` | AGENTS.md invariant 7 | `crates/pop3kit/tests/codec.rs::secrets_are_not_shown_by_debug` |
| [ok] | `pop3.reply.status`: only upper-case `+OK` and `-ERR` are status indicators, with or without following text | RFC 1939 §3; RFC 1957 | `crates/pop3kit/tests/codec.rs::status_lines_round_trip` |
| [ok] | `pop3.reply.limit`: a status line is at most 512 octets including CRLF, read and written | RFC 2449 §4 | `crates/pop3kit/tests/codec.rs::status_line_limit_is_512_octets` |
| [ok] | `pop3.reply.codes`: a bracketed response code is hierarchical and case-insensitive, and unknown detail is ignored | RFC 2449 §8; RFC 3206 §4 | `crates/pop3kit/tests/codec.rs::response_codes_are_hierarchical_and_case_insensitive` |
| [ok] | `pop3.listing.codec`: drop, scan and unique-id listings have the required form, a unique-id being 1 to 70 printable octets | RFC 1939 §5; RFC 1939 §7 | `crates/pop3kit/tests/codec.rs::listings_parse_strictly` |
| [ok] | `pop3.capa.codec`: capability lines are typed: SASL mechanisms, EXPIRE, LOGIN-DELAY and UTF8 USER | RFC 2449 §5; RFC 2449 §6; RFC 6856 §2.2 | `crates/pop3kit/tests/codec.rs::capabilities_are_typed` |
| [ok] | `pop3.client.session`: greeting, login, transaction commands and QUIT through the update state, with typed results | RFC 1939 §4 to §7 | `crates/pop3kit/tests/client.rs::rfc1939_example_session` |
| [ok] | `pop3.client.state`: a command not permitted in the state is refused, and PASS only follows an accepted USER | RFC 1939 §7 | `crates/pop3kit/tests/client.rs::commands_follow_the_state` |
| [ok] | `pop3.multiline.unstuff`: a multi-line answer is byte-unstuffed and ends at the dot line, however the octets are split | RFC 1939 §3 | `crates/pop3kit/tests/client.rs::retr_is_unstuffed_at_every_split` |
| [ok] | `pop3.multiline.stream`: RETR and TOP hand each line to the caller as it completes, and an ended stream inside one is an error | RFC 1939 §5 | `crates/pop3kit/tests/client.rs::retr_streams_one_line_at_a_time` |
| [ok] | `pop3.multiline.limit`: message lines and listing counts are bounded by the caller's limits | AGENTS.md invariant 4 | `crates/pop3kit/tests/client.rs::listing_count_is_bounded` |
| [ok] | `pop3.client.hostile`: a malformed, mismatched or ill-terminated answer ends the session | RFC 1939 §3 | `crates/pop3kit/tests/client.rs::hostile_replies_are_errors` |
| [ok] | `pop3.client.unsolicited`: octets nobody asked for are never taken as the answer to a later command | AGENTS.md invariant 4 | `crates/pop3kit/tests/client.rs::unsolicited_and_oversize_lines_are_errors` |
| [ok] | `pop3.tls.cleartext`: USER, PASS, AUTH PLAIN and AUTH LOGIN are refused without TLS unless the caller allows it | RFC 2595 §2.3; RFC 5034 §4 | `crates/pop3kit/tests/client.rs::cleartext_passwords_are_refused_by_default` |
| [ok] | `pop3.tls.stls`: after STLS succeeds the capabilities are forgotten and STLS cannot be repeated | RFC 2595 §4 | `crates/pop3kit/tests/client.rs::stls_hands_off_and_forgets_capabilities` |
| [ok] | `pop3.tls.injection`: clear text behind the STLS reply ends the session and is never read as protected | RFC 2595 §4; AGENTS.md invariant 6 | `crates/pop3kit/tests/client.rs::clear_text_after_stls_is_fatal` |
| [ok] | `pop3.auth.initial`: the AUTH initial response is inline only when SASL is announced and the line fits, else sent after an empty challenge | RFC 5034 §3; RFC 5034 §4 | `crates/pop3kit/tests/client.rs::auth_holds_the_initial_response_for_an_empty_challenge` |
| [ok] | `pop3.auth.exchange`: challenges and responses are carried as opaque base64, and the client can cancel with an asterisk | RFC 5034 §4 | `crates/pop3kit/tests/client.rs::auth_challenges_are_carried_as_base64` |
| [ok] | `pop3.auth.badbase64`: a challenge that is not strict base64 cancels the exchange | RFC 5034 §4 | `crates/pop3kit/tests/client.rs::auth_cancels_a_challenge_that_is_not_base64` |
| [ok] | `pop3.auth.bounds`: challenge rounds and exchange line length are bounded by the caller | RFC 5034 §4 | `crates/pop3kit/tests/client.rs::auth_rounds_and_lines_are_bounded` |
| [ok] | `pop3.utf8.client`: non-ASCII names need the announced UTF8 USER, and STLS is not sent after UTF8 | RFC 6856 §2.1; RFC 6856 §2.2 | `crates/pop3kit/tests/client.rs::utf8_is_not_followed_by_stls_and_gates_names` |
| [ok] | `pop3.utf8.lang`: LANG without a range is read as a listing and with one as a single line | RFC 6856 §3.2 | `crates/pop3kit/tests/client.rs::lang_listing_and_choice` |
| [ok] | `pop3.server.transaction`: the server peer answers STAT, LIST, UIDL, RETR and TOP, byte-stuffed | RFC 1939 §5; RFC 1939 §7 | `crates/pop3kit/tests/server.rs::transaction_commands` |
| [ok] | `pop3.server.update`: only QUIT from the transaction state removes messages, and only those marked | RFC 1939 §6 | `crates/pop3kit/tests/server.rs::quit_removes_only_what_was_marked` |
| [ok] | `pop3.server.state`: an unknown, malformed or ill-timed command is answered -ERR | RFC 1939 §3 | `crates/pop3kit/tests/server.rs::state_and_syntax_errors_are_answered` |
| [ok] | `pop3.server.bounds`: refused commands, refused logins and line length are bounded | AGENTS.md invariant 4 | `crates/pop3kit/tests/server.rs::refused_commands_are_bounded` |
| [ok] | `pop3.server.stls`: commands pipelined behind STLS are never executed | RFC 2595 §4 | `crates/pop3kit/tests/server.rs::stls_refuses_pipelined_clear_text` |
| [ok] | `pop3.server.auth`: the server peer runs an AUTH exchange, honours the cancel line and refuses bad base64 and a second AUTH | RFC 5034 §4 | `crates/pop3kit/tests/server.rs::auth_exchange_and_its_failures` |
| [ok] | `pop3.peers`: the client and the server peer complete STLS, AUTH, RETR and QUIT octet by octet | RFC 1939; RFC 2595 §4; RFC 5034 §4 | `crates/pop3kit/tests/server.rs::client_and_server_agree` |

## M2: authentication

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `pop3.auth.sasl`: drive AUTH with the mechanisms of `mxkit-sasl`, with the service name `pop` | RFC 5034 §4; RFC 4422 §3 | `crates/pop3kit/tests/client.rs::auth_sasl_mechanisms` |
| [ok] | `pop3.auth.apop-digest`: compute and verify the APOP digest from the timestamp and the shared secret, behind the `apop` feature (decision D1) | RFC 1939 §7; RFC 6856 §2.2 | `crates/pop3kit/tests/codec.rs::apop_digest` |
| [ok] | `pop3.utf8.saslprep`: prepare UTF-8 user names and passwords before USER, PASS and APOP, client and server (decision D2) | RFC 6856 §2.2 | `crates/pop3kit/tests/server.rs::utf8_saslprep` |

## M3: pipelining, streaming and transport

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `pop3.client.pipelining`: several commands outstanding when PIPELINING is announced, answers matched in order | RFC 2449 §6.6 | `crates/pop3kit/tests/client.rs::client_pipelining` |
| [ok] | `pop3.server.stream`: the server peer sends a message from a caller's source line by line instead of from memory | RFC 1939 §3 | `crates/pop3kit/tests/server.rs::server_streams_a_message` |
| [ok] | `pop3.server.backpressure`: pipelined commands are not answered past OUTPUT_LIMIT of output still to be taken, and none is dropped or reordered | AGENTS.md invariant 4; RFC 2449 §6.6 | `crates/pop3kit/tests/server.rs::pipelined_answers_wait_for_the_output_to_be_taken` |
| [ok] | `pop3.utf8.lang-server`: the server peer answers LANG | RFC 6856 §3; RFC 4647 §3.3.1 | `crates/pop3kit/tests/server.rs::server_lang` |
| [ok] | `pop3.tls.driver`: an I/O driver runs Implicit TLS and STLS and checks the server identity (decision D3) | RFC 8314 §3.1; RFC 7817 §3; RFC 2595 §4 | `crates/pop3kit-client/tests/driver.rs::tls_driver` |

| [ok] | `pop3.tls.key-usage`: a server certificate whose Key Usage extension does not assert digitalSignature is refused | RFC 9846 §4.5.1.2; RFC 5246 §7.4.2 | `crates/pop3kit-client/tests/driver.rs::a_key_usage_without_digital_signature_is_refused` |

| [ok] | `pop3.client.idle`: what the server sends while it owes no answer ends the connection and answers no later command | AGENTS.md invariant 4; RFC 1939 §3 | `crates/pop3kit-client/tests/driver.rs::what_a_server_says_while_idle_answers_nothing` |

| [ok] | `pop3.client.addresses`: an address that does not answer leaves time to try the host's others | AGENTS.md invariant 4 | `crates/pop3kit-client/src/connection.rs::an_address_that_does_not_answer_leaves_time_for_the_next` |

## M4: interoperation

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | `pop3.interop.server`: an opted-in test against a locally run POP3 server, with its version recorded | RFC 1939 | `crates/pop3kit/tests/roadmap_stubs.rs::interop_with_a_real_server` |

## M5: a server host

`pop3kit-server` serves the mail `smtpkit-server` delivered.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `pop3.server.late-maildrop`: the maildrop can be given when the sign-in is accepted | RFC 1939 §4 | `crates/pop3kit/tests/server.rs::a_maildrop_is_given_at_sign_in` |
| [ok] | `pop3.server.update-report`: a caller can answer QUIT after it has removed the messages, with -ERR when it could not | RFC 1939 §6 | `crates/pop3kit/tests/server.rs::quit_is_answered_after_the_removal` |
| [ok] | `pop3.server.eight-bit`: non-ASCII content goes to a client outside UTF-8 mode only from a server that does not offer UTF8 and is told to send it | RFC 6856 §2.1; RFC 1939 §11 | `crates/pop3kit/tests/server.rs::eight_bit_content_is_sent_only_where_utf8_is_not_offered` |
| [ok] | `pop3.host.read-delete`: mail in the delivery store is listed, sent octet for octet and removed, only at QUIT | RFC 1939 §5, §6; `smtpkit/docs/store.md` | `crates/pop3kit-server/tests/server.rs::delivered_mail_is_read_and_deleted` |
| [ok] | `pop3.host.stls`: STLS protects the sign-in, and none is offered before it | RFC 2595 §4; RFC 5034 §4 | `crates/pop3kit-server/tests/server.rs::stls_protects_the_sign_in` |
| [ok] | `pop3.host.stls-injection`: what is pipelined behind STLS is never run | RFC 2595 §4; AGENTS.md invariant 6 | `crates/pop3kit-server/tests/server.rs::what_is_piped_behind_stls_is_never_run` |
| [ok] | `pop3.host.cleartext`: a password outside TLS is refused unless the configuration allows it | RFC 8314 §4.1; RFC 5034 §4 | `crates/pop3kit-server/tests/server.rs::a_password_outside_tls_needs_the_setting` |
| [ok] | `pop3.host.cleartext-loopback`: that setting is taken only with loopback clear-text listeners | RFC 8314 §4.1 | `crates/pop3kit-server/tests/server.rs::cleartext_passwords_are_only_for_loopback` |
| [ok] | `pop3.host.config`: an unknown key or bad value is refused by line, and the default listener is loopback | AGENTS.md invariant 4; RFC 8314 §3.1 | `crates/pop3kit-server/tests/server.rs::the_settings_are_read_strictly_and_listen_on_loopback_by_default` |
| [ok] | `pop3.host.lock`: one session holds a maildrop, and a session that ends without QUIT removes nothing | RFC 1939 §4, §6; RFC 2449 §8.1.2 | `crates/pop3kit-server/tests/server.rs::one_session_at_a_time_holds_the_maildrop_and_only_quit_removes` |
| [ok] | `pop3.host.uidl`: unique-ids last across restarts and are not reused | RFC 1939 §7 (erratum 529) | `crates/pop3kit-server/tests/server.rs::unique_ids_last_across_restarts_and_are_not_reused` |
| [ok] | `pop3.host.unsendable`: a stored message with a bare CR or LF or no final CRLF is refused and can be deleted | RFC 1939 §3; AGENTS.md invariant 4 | `crates/pop3kit-server/tests/server.rs::what_cannot_be_sent_is_refused_and_can_be_deleted` |
| [ok] | `pop3.host.lines`: what can be sent is told from what cannot, holding one bounded line | AGENTS.md invariant 4 | `crates/pop3kit-server/src/message.rs::only_whole_crlf_lines_are_sent` |
| [ok] | `pop3.host.line-bound`: a stored line over 1 MiB is not sent, and no more than that is held | AGENTS.md invariant 4 | `crates/pop3kit-server/src/message.rs::a_line_is_bounded` |
| [ok] | `pop3.host.eight-bit`: 8-bit content is sent as delivered, and refused outside UTF-8 mode when UTF8 is offered | RFC 6856 §2.1, §5 | `crates/pop3kit-server/tests/server.rs::eight_bit_mail_is_sent_as_it_is_unless_utf8_is_offered` |
| [ok] | `pop3.host.auth`: AUTH PLAIN signs a user in as no one else | RFC 4616 §2; RFC 5034 §4 | `crates/pop3kit-server/tests/server.rs::auth_plain_signs_in_as_oneself_only` |
| [ok] | `pop3.host.failures`: a connection is closed after its failed sign-ins, an account at an address is slowed, and no password is refused for the failures of others | AGENTS.md invariant 4; RFC 3206 §5 | `crates/pop3kit-server/tests/server.rs::failed_sign_ins_slow_an_account_and_close_a_connection_but_refuse_nobody` |
| [ok] | `pop3.host.connections`: connections are bounded in all and from one address | AGENTS.md invariant 4 | `crates/pop3kit-server/tests/server.rs::connections_are_bounded` |
| [ok] | `pop3.host.failure-window`: failures are forgotten after their window and successes are not counted | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::failures_last_a_window_and_successes_do_not_count` |
| [ok] | `pop3.host.peers`: the addresses remembered are bounded | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::the_peers_remembered_are_bounded` |
| [ok] | `pop3.host.idle`: an idle session is closed without a response and removes nothing | RFC 1939 §3 | `crates/pop3kit-server/tests/server.rs::an_idle_session_is_closed_without_a_word_and_removes_nothing` |
| [ok] | `pop3.host.login-time`: a client that does not sign in in time is closed, however busy | AGENTS.md invariant 4 | `crates/pop3kit-server/tests/server.rs::a_client_that_does_not_sign_in_is_closed_however_busy` |
| [ok] | `pop3.host.long-line`: an over-long command line ends the connection | RFC 2449 §4 | `crates/pop3kit-server/tests/server.rs::an_over_long_line_ends_the_connection` |
| [ok] | `pop3.host.pipelining`: pipelined answers past the output bound all arrive in order | RFC 2449 §6.6 | `crates/pop3kit-server/tests/server.rs::pipelined_answers_past_the_output_bound_all_arrive` |
| [ok] | `pop3.host.stream`: a message is read from the store as the client takes it | AGENTS.md invariant 4 | `crates/pop3kit-server/tests/server.rs::a_large_message_is_read_as_it_is_sent` |
| [ok] | `pop3.host.top-cut`: `TOP` looks through and sends the header, the blank line and the lines asked for and nothing past them, and says exactly where that ends | RFC 1939 §7 | `crates/pop3kit-server/src/message.rs::top_looks_at_the_header_the_blank_line_and_the_lines_asked_for_and_no_more` |
| [ok] | `pop3.host.top-stuffed`: `TOP` of a body with a line that is only a dot, a message without a final CRLF, a bare LF, lines 0 and more lines than the body is byte-for-byte what RFC 1939 says | RFC 1939 §3; RFC 1939 §7 | `crates/pop3kit-server/tests/server.rs::top_is_cut_and_stuffed_exactly` |
| [ok] | `pop3.host.top-bound`: `TOP` takes from the store the octets it sends plus one read of 8 KiB, however large the message and however many are pipelined | AGENTS.md invariant 4 | `crates/pop3kit-server/tests/server.rs::top_reads_from_the_store_only_what_it_sends` |
| [ok] | `pop3.host.top-header-only`: a message with no blank line is all header and is sent whole by `TOP`, an empty one as nothing | RFC 1939 §7 | `crates/pop3kit-server/tests/server.rs::top_of_a_message_with_no_blank_line_is_all_header` |
| [ok] | `pop3.host.failure-isolation`: the failures of one account at an address do not slow another account or address | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::the_failures_of_one_account_do_not_slow_another_at_the_same_address` |
| [ok] | `pop3.host.failure-bound`: no wait passes its bound however many fail, nothing is ever refused, and the right password is looked at and clears the pair | AGENTS.md invariant 4; RFC 9051 §11.7 | `crates/pop3kit-server/src/guard.rs::nothing_is_refused_however_many_fail_and_the_right_password_is_looked_at` |
| [ok] | `pop3.host.failure-queue`: many attempts at one account from one address queue behind each other, none is turned away, and none waits past the cap | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::many_at_once_queue_behind_each_other_and_none_waits_past_the_cap` |
| [ok] | `pop3.host.failure-queue-server`: parallel guesses at one account are all answered by looking at the password, and the right one is accepted after a wait within the cap | AGENTS.md invariant 4 | `crates/pop3kit-server/tests/server.rs::many_connections_guessing_one_account_are_never_turned_away` |
| [ok] | `pop3.host.failure-address-delay`: an address only delays, and never beyond the cap | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::an_address_only_delays_and_never_waits_past_the_cap` |
| [ok] | `pop3.host.login-wait`: the wait a throttle imposes is not taken out of the login time | AGENTS.md invariant 4 | `crates/pop3kit-server/tests/server.rs::a_correct_password_is_not_lost_to_the_login_timeout_for_a_throttle` |
| [ok] | `pop3.host.accounts-room`: room is made in the full table of pairs a batch at a time, keeping those that failed most | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::making_room_is_amortised_and_keeps_what_failed_most` |
| [ok] | `pop3.host.log-kinds`: each kind of log line has its own limit, so one flood cannot hide another | AGENTS.md invariant 4 | `crates/pop3kit-server/src/log.rs::a_flood_of_one_kind_does_not_hide_another` |
| [ok] | `pop3.host.stop-write`: a stop is noticed within a few milliseconds by a write to a client that reads nothing | AGENTS.md invariant 4 | `crates/pop3kit-server/src/session.rs::a_stop_is_noticed_while_a_client_reads_nothing` |
| [ok] | `pop3.host.write-deadline`: the deadline ends a write to a client that reads nothing | AGENTS.md invariant 4 | `crates/pop3kit-server/src/session.rs::the_deadline_ends_a_write_to_a_client_that_reads_nothing` |
| [ok] | `pop3.host.failure-address`: an address that fails across many accounts is slowed as a whole | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::an_address_that_fails_across_many_accounts_is_slowed_as_a_whole` |
| [ok] | `pop3.host.accounts`: the (address, account) pairs remembered are bounded | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::the_accounts_remembered_are_bounded` |
| [ok] | `pop3.host.failure-cap`: a wait is at most 15 s, or half the login timeout when that is less | NIST SP 800-63B-4 §3.2.2; AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::a_wait_is_the_cap_or_half_the_login_timeout_whichever_is_less` |
| [ok] | `pop3.host.failure-repeat`: repeating one wrong password is not a new guess: it waits zero, behind any queue, does not count again and reserves no turn | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::repeating_one_wrong_password_does_not_escalate` |
| [ok] | `pop3.host.failure-different`: different wrong passwords escalate, per account and per address | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::different_wrong_passwords_escalate` |
| [ok] | `pop3.host.failure-recent`: only the last ten wrong passwords of a pair are told from new guesses | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::only_the_last_ten_wrong_passwords_are_told_from_new_guesses` |
| [ok] | `pop3.host.failure-recent-bound`: the passwords remembered of a pair are bounded, and a pair is of fixed size | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::the_recent_passwords_of_a_pair_are_bounded` |
| [ok] | `pop3.host.failure-recent-right`: a repeated password that is right is looked at without a wait, behind any queue, and clears the pair | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::a_repeated_password_that_is_right_is_looked_at_and_clears_the_pair` |
| [ok] | `pop3.host.failure-clear`: the right password after failures clears the pair | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::the_right_password_after_failures_clears_the_pair` |
| [ok] | `pop3.host.failure-unchecked`: an attempt that could not be checked is given back and its password not remembered as wrong | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::an_attempt_that_could_not_be_checked_is_given_back_and_not_remembered` |
| [ok] | `pop3.host.failure-window-forget`: the remembered passwords go with the failures after the window | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::the_failures_are_forgotten_with_their_passwords_after_the_window` |
| [ok] | `pop3.host.failure-secret`: the hashes of passwords and of names are never shown by Debug | AGENTS.md invariant 7 | `crates/pop3kit-server/src/guard.rs::the_hashes_of_passwords_are_not_shown` |
| [ok] | `pop3.host.trusted`: a trusted network is not delayed and not counted, and its connections stay limited | AGENTS.md invariant 4 | `crates/pop3kit-server/src/guard.rs::trusted_networks_are_not_delayed_and_not_counted` |
| [ok] | `pop3.host.trusted-config`: trusted-networks is read strictly, and a trusted client is not slowed | AGENTS.md invariant 4 | `crates/pop3kit-server/tests/server.rs::trusted_networks_are_not_slowed_and_the_setting_is_read_strictly` |
| [ok] | `pop3.host.trusted-parse`: a network holds the addresses of its prefix and family | AGENTS.md invariant 4 | `crates/pop3kit-server/src/network.rs::a_network_holds_the_addresses_of_its_prefix_and_of_its_family` |
| [ok] | `pop3.host.trusted-parse-bad`: a bad network is an error and is never quoted: prefix 0, bits past the prefix, a sign or space or leading zeros in the prefix, a mapped prefix under 96 | AGENTS.md invariant 4 | `crates/pop3kit-server/src/network.rs::a_network_is_read_strictly_and_never_quoted` |
| [ok] | `pop3.host.trusted-parse-mapped`: an IPv4-mapped network is the IPv4 network it holds | AGENTS.md invariant 4 | `crates/pop3kit-server/src/network.rs::an_ipv4_mapped_network_is_the_ipv4_network_it_holds` |
| [ok] | `pop3.host.trusted-parse-list`: a list is separated by commas or white space, is not empty and has at most 64 networks | AGENTS.md invariant 4 | `crates/pop3kit-server/src/network.rs::a_list_is_separated_by_commas_or_white_space_and_bounded` |
| [ok] | `pop3.host.repeat-server`: a repeated wrong password is not slowed, not even behind the queue of that account, and different ones are | AGENTS.md invariant 4 | `crates/pop3kit-server/tests/server.rs::a_repeated_wrong_password_is_not_slowed_and_different_ones_are` |
| [ok] | `pop3.host.stalled-login`: a client that reads nothing does not hold its slot past the login timeout | AGENTS.md invariant 4 | `crates/pop3kit-server/tests/server.rs::a_client_that_reads_nothing_does_not_hold_its_slot_past_the_login_timeout` |
| [ok] | `pop3.host.stalled-idle`: a signed-in client that reads nothing does not hold the maildrop past the idle timeout | AGENTS.md invariant 4 | `crates/pop3kit-server/tests/server.rs::a_signed_in_client_that_reads_nothing_does_not_hold_the_maildrop_past_the_idle_timeout` |
| [ok] | `pop3.host.stls-same-write`: a command in the same write as STLS ends the session unanswered | RFC 2595 §4; AGENTS.md invariant 6 | `crates/pop3kit-server/tests/server.rs::a_command_in_the_same_write_as_stls_ends_the_session` |
| [ok] | `pop3.host.log`: a closed standard error is no panic, and what a client can provoke is rate-limited | AGENTS.md invariant 4 | `crates/pop3kit-server/src/log.rs::a_closed_standard_error_is_not_a_panic` |
| [ok] | `pop3.host.log-limit`: a burst of log lines passes and the rest is counted | AGENTS.md invariant 4 | `crates/pop3kit-server/src/log.rs::a_burst_passes_and_the_rest_is_counted_until_the_interval_is_over` |
| [ok] | `pop3.server.request-debug`: the Debug of a request never shows the mailbox name | AGENTS.md invariant 7 | `crates/pop3kit/tests/server.rs::a_request_never_shows_the_name_in_debug_output` |
| [ok] | `pop3.host.quit-batch`: QUIT hands all the deleted messages to the store in one call | RFC 1939 §6 | `crates/pop3kit-server/tests/server.rs::quit_removes_all_the_deleted_messages_in_one_call` |

## Open owner decisions

- **D5. 8-bit mail for a client that did not send `UTF8` (built 2026-12-14).** `pop3kit-server` does not offer `UTF8`
  by default and sends content as it was delivered, so that a client without RFC 6856 can read it, headers in UTF-8
  included. With `utf8 on` it offers the extension and refuses such a message outside UTF-8 mode, as RFC 6856 §2.1
  requires. Recommendation: keep the default.
- **D6. Time to sign in.** `login-timeout`, 60 s, closes a connection that has not signed in, busy or not. RFC 1939 §3
  asks an inactivity timer to run 10 minutes or more; this is read as a different bound, and the idle timer defaults to
  600 s. Recommendation: keep.
- **D7. One sign-in guard for the mail servers.** `crates/pop3kit-server/src/guard.rs` and `network.rs` are kept
  byte-identical with those of `imapkit-server` (delay only, 15 s or half the login timeout at most, a repeat of one of
  the last 10 wrong passwords of a pair waits zero and is not counted, `trusted-networks` that refuse a prefix of 0 and
  bits past the prefix), so that they can be lifted into one shared crate without a merge. Recommendation: make that
  crate when the owner agrees to a new one; until then change both files together.
- **D1. APOP digest (built 2026-12-13).** No MD5 is written here. `cryptokit` provides it, opt-in, so
  `ApopDigest::compute` and `matches` are behind the cargo feature `apop`, off by default. Without it the caller
  supplies the 16 octets as before.
- **D2. SASLprep (built 2026-12-13).** It is in `mxkit-sasl`. The client prepares `USER`, `PASS` and the `APOP` name
  when the server announces `UTF8 USER`; a server configured to announce it prepares what it receives; the APOP
  digest prepares the secret.
- **D3. TLS driver (built 2026-12-13).** The library stays sans-I/O. The driver is a second crate, `pop3kit-client`,
  over `tlskit` and `certpath`. The recommendation was to wait for a consumer; the owner asked for the open rows to be
  built, and there is none yet. It checks no revocation and reads no system certificate store: the caller names the
  trust anchors.
- **D4. Cleartext default.** The client and server refuse password commands without TLS unless told otherwise, which
  is stricter than RFC 1939 and matches RFC 2595 §2.3 and RFC 5034 §4. Recommendation: keep.
