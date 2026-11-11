"""Speed-only patch for NTLFlowLyzer (d99cd53): same flows, same features.

Usage: ntlfast_patch.py NTLFlowLyzer/   (the package directory of a copy)

1. Idle-flow scan once per 60 s of capture time, not on every flow that ends.
   A flow idle past the timeout still ends on its next packet (flow_is_ended)
   or at the end of the file, so the rows are the same; only their order moves.
2. Finished flows go to the shared list in one call, not one call per flow.
3. Feature extraction: each batch is split into tasks of 2,000 flows, so every
   pool worker gets work (the stock code submits one task per batch).
4. The two polling loops sleep 50 ms between polls of the shared lists.
"""
import pathlib
import sys

pkg = pathlib.Path(sys.argv[1])


def patch(rel, pairs):
    p = pkg / rel
    s = p.read_text()
    for a, b in pairs:
        assert s.count(a) == 1, (rel, a[:60])
        s = s.replace(a, b)
    p.write_text(s)


patch("network_flow_capturer/network_flow_capturer.py", [
    ("        self.__finished_flows = []\n",
     "        self.__finished_flows = []\n        self.__last_idle_scan = None\n"),
    ("""                with flows_lock:
                    for ff in self.__finished_flows:
                        flows.append(ff)
                    self.__finished_flows.clear()

            if len(self.__ongoing_flows) >= self.__check_flows_ending_min_flows:
""",
     """                with flows_lock:
                    flows.extend(self.__finished_flows)
                    self.__finished_flows.clear()

            now = float(packet.get_timestamp())
            if self.__last_idle_scan is None:
                self.__last_idle_scan = now
            if len(self.__ongoing_flows) >= self.__check_flows_ending_min_flows \\
                    and now - self.__last_idle_scan >= 60:
                self.__last_idle_scan = now
"""),
])

patch("network_flow_analyzer.py", [
    ("import dpkt\n", "import dpkt\nimport time\n"),
    ("""                print(f">> Extracting features of {len(temp_flows)} number of flows...")
                pool.starmap_async(feature_extractor.execute,
                        [(self.__data, self.__data_lock, temp_flows,
                        self.__config.features_ignore_list, self.__config.label)])
                del temp_flows
            if self.__capturer_thread_finish.get():""",
     """                print(f">> Extracting features of {len(temp_flows)} number of flows...")
                self.__submit(pool, feature_extractor, temp_flows)
                del temp_flows
            if self.__capturer_thread_finish.get():"""),
    ("""                print(f">> Extracting features of the last {len(temp_flows)} number of flows...")
                pool.starmap_async(feature_extractor.execute,
                        [(self.__data, self.__data_lock, temp_flows,
                        self.__config.features_ignore_list, self.__config.label)])
                del temp_flows
""",
     """                print(f">> Extracting features of the last {len(temp_flows)} number of flows...")
                self.__submit(pool, feature_extractor, temp_flows)
                del temp_flows
            time.sleep(0.05)

    def __submit(self, pool, feature_extractor, flows, chunk=2000):
        pool.starmap_async(feature_extractor.execute,
                [(self.__data, self.__data_lock, flows[i:i + chunk],
                  self.__config.features_ignore_list, self.__config.label)
                 for i in range(0, len(flows), chunk)])
"""),
    ("""            with self.__feature_extractor_watchdog_lock:
                if self.__extractor_thread_finish.get():""",
     """            time.sleep(0.05)
            with self.__feature_extractor_watchdog_lock:
                if self.__extractor_thread_finish.get():"""),
])
print("patched", pkg)
