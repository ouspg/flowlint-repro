Synthetic canaries (synth.py cases, 500 instances each, inject.py seed 1), flowlint v2 per extractor.
FIRE / ok / i(nfo) / - (n/a). Cells marked (missed)/(false) disagree with the prediction from the mechanism.

| check | v3 | stock-v6on | stock-fixed | huang-ref | huang-main | huang-fixed | pycic | nfm | nfstream | argus | zeek |
|---|---|---|---|---|---|---|---|---|---|---|---|
| ipv6_present | FIRE | ok | ok | FIRE | ok | ok | FIRE | FIRE | ok | ok |  |
| ipv6_zero_flags | - | FIRE | ok | - | ok | ok | - | - | - | - |  |
| ipv6_protocol_0 | ok | FIRE | ok | ok | FIRE | FIRE | ok | ok | - | - |  |
| infinite_rates | FIRE | FIRE | FIRE | FIRE | FIRE | FIRE | ok | i | - | - |  |
| offload_frames | FIRE | FIRE | FIRE | FIRE | FIRE | FIRE | FIRE | FIRE | - | - |  |
| inferred_flow_timeout | i | i | i | i | i | i | i | i | - | - |  |
| timestamp_resolution | i | i | i | i | i | i | i | i | - | - |  |
| file_boundaries | ok | - | - | - | - | - | ok | - | - | - | - |
| timeout_splits | FIRE | FIRE | FIRE | FIRE | FIRE | FIRE | - | FIRE | - | - |  |
| flow_id_order | i | i | i | i | i | i | - | i | - | - |  |
| disordered_input | FIRE | FIRE | FIRE | FIRE | FIRE | FIRE | ok | ok | - | - |  |
| ipv4_frames_as_ipv6 | ok | ok | ok | ok | ok | ok | ok | ok | - | - |  |
| unsupported_traffic | FIRE | FIRE | FIRE | FIRE | FIRE | FIRE | ok | ok | - | - |  |
| split_after_first_fin | FIRE | ok | ok | ok | ok | ok | ok | ok | - | - |  |
| split_syn_retries | - | FIRE | FIRE | FIRE | FIRE | FIRE | ok | FIRE | - | - |  |
| tcp_flag_counts | FIRE | ok | ok | ok | ok | ok | ok | ok | - | - |  |
| first_packet_twice | ok | ok | ok | ok | ok | ok | FIRE | - | - | - |  |
| single_packet_flows_missing | FIRE | FIRE | FIRE | ok | ok | ok | - | - | - | - |  |
| time_and_length_units | i | i | i | i | i | i | i | i | - | - |  |
| post_processing | ok | ok | ok | ok | ok | ok | FIRE | ok | ok | ok |  |
| timestamp_format | FIRE | i | i | FIRE | i | FIRE | FIRE | i | - | - |  |
| csv_format | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok |  |
| rows_dropped_by_reader | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok |  |
| spreadsheet_row_cap | ok | ok | ok | ok | ok | ok | ok | ok | ok | ok |  |
| timestamps_out_of_range | FIRE | FIRE | FIRE | FIRE | FIRE | FIRE | FIRE | FIRE | - | - |  |
| icmp_missing | FIRE | FIRE | ok | ok | ok | ok | ok | ok | - | - |  |
| ipv6_milliseconds | - | FIRE | ok | - | ok | ok | - | - | - | - |  |
| ipv6_udp_header_length | - | FIRE | ok | - | ok | ok | - | - | - | - |  |
| capture_loss |  |  |  |  |  |  |  |  |  |  | ok |
| direction_guessed |  |  |  |  |  |  |  |  |  |  | i |

Predicted cells: 112 per-check rows over 14 checks; disagreements: none
