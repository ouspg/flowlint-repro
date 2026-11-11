"""Minimal, feature-neutral patches to CICFlowMeter master (98a5eba) for streaming long captures.

CIC_PATCH_UPTO=5 stops after the input/output plumbing (steps 1-5: IPv6 read, FIFO-safe,
one writer, epoch timestamps), leaving stock behaviour otherwise: the control build for
stock CICFlowMeter with IPv6 switched on."""
import os, pathlib, re, sys

UPTO = int(os.environ.get("CIC_PATCH_UPTO", "99"))

root = pathlib.Path(sys.argv[1])
def sub(path, old, new, count=1):
    p = root / path
    s = p.read_text()
    if old not in s:
        sys.exit(f"patch anchor not found in {path}: {old[:60]!r}")
    p.write_text(s.replace(old, new, count))

cmd = "src/main/java/cic/cs/unb/ca/ifm/Cmd.java"
# 1. IPv6 too (LSPR has v6 flows).
sub(cmd, "boolean readIP6 = false;", "boolean readIP6 = true;")
# 2. No Tika sniffing: it consumes bytes from a FIFO.
sub(cmd, "if (!SwingUtils.isPcapFile(in)) {", "if (false) {")
# 4+5. One buffered gzip writer; flows still open at EOF go to <name>_tail.csv.
sub(cmd, "flowGen.addFlowListener(new FlowListener(fileName,outPath));",
    "FlowListener listener = new FlowListener(fileName,outPath);\n        flowGen.addFlowListener(listener);")
sub(cmd, "flowGen.dumpLabeledCurrentFlow(saveFileFullPath.getPath(), FlowFeature.getHeader());",
    "listener.close();\n        flowGen.dumpLabeledCurrentFlow(outPath+fileName+\"_tail.csv\", FlowFeature.getHeader());")
sub(cmd, "long lines = SwingUtils.countLines(saveFileFullPath.getPath());", "long lines = listener.cnt;")
s = (root / cmd).read_text()
i = s.index("    static class FlowListener implements FlowGenListener {")
j = s.rindex("}")  # end of class Cmd
listener = '''    static class FlowListener implements FlowGenListener {
        private final java.io.Writer out;
        long cnt;

        public FlowListener(String fileName, String outPath) {
            try {
                out = new java.io.BufferedWriter(new java.io.OutputStreamWriter(
                        new java.util.zip.GZIPOutputStream(new java.io.FileOutputStream(
                                outPath + fileName + FlowMgr.FLOW_SUFFIX + ".gz"), 1 << 20)), 1 << 20);
                out.write(FlowFeature.getHeader());
                out.write("\\n");
            } catch (java.io.IOException e) {
                throw new RuntimeException(e);
            }
        }

        @Override
        public void onFlowGenerated(BasicFlow flow) {
            try {
                out.write(flow.dumpFlowBasedFeaturesEx());
                out.write("\\n");
            } catch (java.io.IOException e) {
                throw new RuntimeException(e);
            }
            if (++cnt % 1000000 == 0) {
                System.out.println(String.format("%d flows", cnt));
            }
        }

        void close() {
            try {
                out.close();
            } catch (java.io.IOException e) {
                throw new RuntimeException(e);
            }
        }
    }

'''
(root / cmd).write_text(s[:i] + listener + s[j:])

# 3. Column 7: epoch microseconds (LSPR's mTimestampStart) instead of a seconds-resolution date.
sub("src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java",
    'String starttime = DateFormatter.convertMilliseconds2String(flowStartTime/1000L, "dd/MM/yyyy hh:mm:ss a");\n    \tdump.append(starttime).append(separator);',
    'dump.append(flowStartTime).append(separator);')

# Build against the bundled jnetpcap jar instead of a mavenLocal install.
sub("build.gradle", "compile group: 'org.jnetpcap', name: 'jnetpcap', version:'1.4.1'",
    "compile files('jnetpcap/linux/jnetpcap-1.4.r1425/jnetpcap.jar')")
print("patched")

if UPTO < 6:
    sys.exit(print("patched 98a5eba: steps 1-5 only (stock + IPv6 on)"))
# 6. Sweep flows past the flow timeout every 10 s of packet time. Stock only checks
#    a flow's timeout when its next packet arrives, so on a long stream nearly every
#    flow stays in memory until EOF (99% of flows in a 0.3 GB test hour). Closing a
#    flow older than flowTimeOut emits the same record stock would emit later; the
#    differences: single-packet flows are emitted (stock emits them at EOF, but drops
#    them if a same-ID packet arrives after the timeout), and a continuation flow takes
#    the new packet's direction instead of the old flow's.
gen = "src/main/java/cic/cs/unb/ca/jnetpcap/FlowGenerator.java"
sub(gen, """    	BasicFlow   flow;
    	long        currentTimestamp = packet.getTimeStamp();""",
"""    	BasicFlow   flow;
    	long        currentTimestamp = packet.getTimeStamp();
    	if (currentTimestamp - lastSweep > 10000000L) {
    		sweep(currentTimestamp);
    		lastSweep = currentTimestamp;
    	}""")
sub(gen, """	public void addFlowListener(FlowGenListener listener) {""",
"""	private long lastSweep = 0L;

	private void sweep(long now) {
		java.util.Iterator<java.util.Map.Entry<String, BasicFlow>> it = currentFlows.entrySet().iterator();
		while (it.hasNext()) {
			BasicFlow f = it.next().getValue();
			if (now - f.getFlowStartTime() > flowTimeOut) {
				if (mListener != null) {
					mListener.onFlowGenerated(f);
				} else {
					finishedFlows.put(getFlowCount(), f);
				}
				it.remove();
			}
		}
	}

	public void addFlowListener(FlowGenListener listener) {""")
print("patched sweep")

# 7. BasicFlow keeps every packet of a flow in forward/backward lists, but every feature
#    only calls .size() on them. A bulk flow can hold millions of packets within the 120 s
#    flow timeout (OOM at 2 GB heap on a long capture). Replace the lists with a counter that answers
#    size() and drops the packet. getForward()/getBackward() have no callers.
bf = "src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java"
sub(bf, "\t\tthis.forward = new ArrayList<BasicPacketInfo>();\n\t\tthis.backward = new ArrayList<BasicPacketInfo>();",
    "\t\tthis.forward = new PacketCounter();\n\t\tthis.backward = new PacketCounter();")
p = root / bf
s = p.read_text()
j = s.rindex("}", 0, s.index("class MutableInt"))  # BasicFlow closes before MutableInt
p.write_text(s[:j] + '''
	/** Counts packets instead of storing them: every feature only uses size(). */
	private static final class PacketCounter extends java.util.AbstractList<BasicPacketInfo> {
		private int n;
		@Override public boolean add(BasicPacketInfo p) { n++; return true; }
		@Override public int size() { return n; }
		@Override public BasicPacketInfo get(int i) { throw new UnsupportedOperationException("packets are not stored"); }
	}
''' + s[j:])
print("patched packet counter")

# 8. Stock IPv6 path (latent upstream: IPv6 is off by default) is broken: timestamps in
#    milliseconds (IPv4 uses microseconds), no TCP flags or window, UDP header length read
#    from the TCP header. Non-TCP/UDP packets get protocol 0 on both paths. Fix all of it.
#    Other protocols get the IP protocol / next-header number. Header bytes as in LSPR23/24:
#    ICMP 8, other IPv4 the IP header length, IPv6 40; payload from the IP length fields
#    (jnetpcap's getPayloadLength() stops at a decoded ICMP header). TCP/UDP
#    branches override these. NB LSPR24's fork fixed the timestamps and protocols but not
#    IPv6 TCP flags/window (all zero there): zero those post hoc to compare with LSPR.
import re
pr = root / "src/main/java/cic/cs/unb/ca/jnetpcap/PacketReader.java"
s = pr.read_text()
n_ts = s.count("packetInfo.setTimeStamp(packet.getCaptureHeader().timestampInMillis());")
s = s.replace("packetInfo.setTimeStamp(packet.getCaptureHeader().timestampInMillis());",
              "packetInfo.setTimeStamp(packet.getCaptureHeader().timestampInMicros());")
s, n_flags = re.subn(r"packetInfo\.setHeaderBytes\(tcp\.getHeaderLength\(\)\);(\s*)packetInfo\.setProtocol\(6\);",
    r"packetInfo.setHeaderBytes(tcp.getHeaderLength());\1packetInfo.setProtocol(6);"
    r"\1packetInfo.setTCPWindow(tcp.window());"
    r"\1packetInfo.setFlagFIN(tcp.flags_FIN());\1packetInfo.setFlagPSH(tcp.flags_PSH());"
    r"\1packetInfo.setFlagURG(tcp.flags_URG());\1packetInfo.setFlagSYN(tcp.flags_SYN());"
    r"\1packetInfo.setFlagACK(tcp.flags_ACK());\1packetInfo.setFlagECE(tcp.flags_ECE());"
    r"\1packetInfo.setFlagCWR(tcp.flags_CWR());\1packetInfo.setFlagRST(tcp.flags_RST());", s)
s, n_udp = re.subn(r"packetInfo\.setHeaderBytes\(tcp\.getHeaderLength\(\)\);(\s*)packetInfo\.setProtocol\(17\);",
    r"packetInfo.setHeaderBytes(udp.getHeaderLength());\1packetInfo.setProtocol(17);", s)
s, n_v4 = re.subn(r"(packetInfo\.setDst\(this\.ipv4\.destination\(\)\);)",
    r"\1\n\t\t\t\tpacketInfo.setProtocol(this.ipv4.type());"
    r"\n\t\t\t\tint ipHdr = this.ipv4.getHeaderLength(), icmpHdr = this.ipv4.type() == 1 ? 8 : 0;"
    r"\n\t\t\t\tpacketInfo.setHeaderBytes(icmpHdr > 0 ? icmpHdr : ipHdr);"
    r"\n\t\t\t\tpacketInfo.setPayloadBytes(Math.max(0, this.ipv4.length() - ipHdr - icmpHdr));", s, count=1)
s, n_v6 = re.subn(r"(packetInfo\.setDst\(this\.ipv6\.destination\(\)\);)",
    r"\1\n\t\t\t\tpacketInfo.setProtocol(this.ipv6.next());\n\t\t\t\tpacketInfo.setHeaderBytes(40);"
    r"\n\t\t\t\tpacketInfo.setPayloadBytes(this.ipv6.length());", s, count=1)
pr.write_text(s)
print(f"patched ipv6: ts={n_ts} flags={n_flags} udp={n_udp} v4other={n_v4} v6other={n_v6}")
if not (n_ts >= 1 and n_flags >= 1 and n_udp >= 1 and n_v4 == 1 and n_v6 == 1):
    sys.exit("ipv6 patch: unexpected match counts")
