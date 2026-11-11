"""Patches for streaming long captures through the Huang et al. CICFlowMeter fork
(helene-huang/CICFlowMeter, branch fix/packet-segment-lengths, 59fe291; Engelen lineage).

    python3 patch_hh.py <checkout>

Feature computation is unchanged except where noted: the IPv6 path is fixed (the fork,
like every CICFlowMeter, leaves it broken and disabled), and retransmission memory is
bounded. Every anchor is asserted, so drift in the base fails loudly.
"""
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
J = root / "src/main/java/cic/cs/unb/ca"


def edit(rel, fn):
    p = J / rel
    s = fn(p.read_text())
    p.write_text(s)


def sub(s, old, new, count=1):
    n = s.count(old)
    if n != count:
        sys.exit(f"anchor found {n}x, expected {count}: {old[:70]!r}")
    return s.replace(old, new)


def resub(s, pat, repl, count=1, flags=0):
    s2, n = re.subn(pat, repl, s, flags=flags)
    if n != count:
        sys.exit(f"pattern matched {n}x, expected {count}: {pat[:70]!r}")
    return s2


# 1. Cmd: read IPv6; Tika content sniffing only for regular files (it reads the head
#    of the input, which would consume it from a FIFO or stdin); one buffered writer
#    instead of reopening the CSV for every flow, gzip only with -Dcic.gzip=true; flows
#    still open at EOF go through the same writer (one output file, as stock).
def cmd(s):
    s = sub(s, "boolean readIP6 = false;", "boolean readIP6 = true;")
    s = sub(s, "            if (!SwingUtils.isPcapFile(in)) {",
            "            // Content sniffing reads from the input, which would consume the head of a\n"
            "            // FIFO or stdin; only regular files are checked.\n"
            "            if (in.isFile() && !SwingUtils.isPcapFile(in)) {")
    s = sub(s, "flowGen.addFlowListener(new FlowListener(fileName,outPath));",
            "FlowListener listener = new FlowListener(fileName,outPath);\n        flowGen.addFlowListener(listener);")
    s = sub(s, "flowGen.dumpLabeledCurrentFlow(saveFileFullPath.getPath(), FlowFeature.getHeader());",
            "flowGen.flushCurrentFlows();\n        listener.close();")
    s = sub(s, "long lines = SwingUtils.countLines(saveFileFullPath.getPath());", "long lines = listener.cnt;")
    i = s.index("    static class FlowListener implements FlowGenListener {")
    j = s.rindex("}")
    return s[:i] + '''    static class FlowListener implements FlowGenListener {
        private final java.io.Writer out;
        long cnt;

        public FlowListener(String fileName, String outPath) {
            try {
                boolean gzip = Boolean.getBoolean("cic.gzip");
                java.io.OutputStream file = new java.io.FileOutputStream(
                        outPath + fileName + FlowMgr.FLOW_SUFFIX + (gzip ? ".gz" : ""));
                out = new java.io.BufferedWriter(new java.io.OutputStreamWriter(
                        gzip ? new java.util.zip.GZIPOutputStream(file, 1 << 20) : file), 1 << 20);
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

''' + s[j:]


edit("ifm/Cmd.java", cmd)


# 2. BasicFlow: column 7 as epoch microseconds (LSPR's mTimestampStart) with
#    -Dcic.epochMicros=true, the formatted string otherwise; packet lists replaced by
#    counters (every feature only uses size()); retransmission memory bounded
#    (RecentTcpPackets below).
def basicflow(s):
    s = resub(s, r"String starttime = DateFormatter\.convertEpochTimestamp2String\(flowStartTime\);\s*"
                 r"dump\.append\(starttime\)\.append\(separator\);",
              "if (EPOCH_MICROS) {\n"
              "            dump.append(flowStartTime).append(separator);\n"
              "        } else {\n"
              "            dump.append(DateFormatter.convertEpochTimestamp2String(flowStartTime)).append(separator);\n"
              "        }")
    s = resub(s, r"this\.(forward|backward) = new ArrayList<BasicPacketInfo>\(\);",
              r"this.\1 = new PacketCounter();", count=2)
    s = sub(s, "this.tcpPacketsSeen = new HashSet<TcpRetransmissionDTO>();",
            "this.tcpPacketsSeen = new RecentTcpPackets();")
    j = s.rindex("}", 0, s.index("class MutableInt"))  # BasicFlow closes before MutableInt
    return s[:j] + '''
    private static final boolean EPOCH_MICROS = Boolean.getBoolean("cic.epochMicros");

    /** Counts packets instead of storing them: every feature only uses size(). */
    private static final class PacketCounter extends java.util.AbstractList<BasicPacketInfo> {
        private int n;
        @Override public boolean add(BasicPacketInfo p) { n++; return true; }
        @Override public int size() { return n; }
        @Override public BasicPacketInfo get(int i) { throw new UnsupportedOperationException("packets are not stored"); }
    }
''' + s[j:]


edit("jnetpcap/BasicFlow.java", basicflow)

edit("jnetpcap/TcpRetransmissionDTO.java", lambda s: sub(
    s, "    @Override\n    public int hashCode() {",
    "    public long getTimestamp() {\n        return timestamp;\n    }\n\n    @Override\n    public int hashCode() {"))

(J / "jnetpcap/RecentTcpPackets.java").write_text('''package cic.cs.unb.ca.jnetpcap;

import java.util.AbstractSet;
import java.util.Iterator;
import java.util.LinkedHashSet;

/**
 * Retransmission memory for one TCP connection, bounded to the last 300 s and 100k packets.
 * Unbounded (a plain HashSet carried across flow continuations) it holds one entry per
 * packet for the life of the connection. Old entries are evicted before each add, so a
 * packet repeating one last seen more than 300 s (or 100k packets) earlier is not counted
 * as a retransmission. At 60 s, keepalive probes (75 s apart, identical seq/ack) stopped
 * counting as they do in the unbounded set.
 */
public final class RecentTcpPackets extends AbstractSet<TcpRetransmissionDTO> {
    static final long WINDOW_US = 300000000L;
    static final int MAX = 100000;
    private final LinkedHashSet<TcpRetransmissionDTO> seen = new LinkedHashSet<>();

    @Override
    public boolean add(TcpRetransmissionDTO dto) {
        long cutoff = dto.getTimestamp() - WINDOW_US;
        Iterator<TcpRetransmissionDTO> it = seen.iterator();
        while (it.hasNext()) {
            TcpRetransmissionDTO old = it.next();
            if (seen.size() >= MAX || old.getTimestamp() < cutoff) {
                it.remove();
            } else {
                break;
            }
        }
        return seen.add(dto);
    }

    @Override
    public boolean contains(Object o) {
        return seen.contains(o);
    }

    @Override
    public Iterator<TcpRetransmissionDTO> iterator() {
        return seen.iterator();
    }

    @Override
    public int size() {
        return seen.size();
    }
}
''')


# 3. FlowGenerator: a flow only ends when its next packet arrives, so on a long stream
#    nearly every flow stays in memory until EOF. Every 10 s of packet time, write out
#    flows past the flow timeout that have been idle for 300 s (the retransmission window,
#    so a resumed flow's retransmission memory would be empty anyway), and keep a stub of the
#    state their next packet would continue from, so a later packet builds exactly the
#    flow it would have. UDP stubs end when the next packet would start a fresh flow
#    anyway (idle > flow timeout); TCP stubs after an hour idle (the fork would continue a
#    TCP flow idle for longer). Verified on a one-hour capture (1.27M flows): every feature and
#    endpoint column identical with and without the sweep; only the Flow ID label differs on
#    ~1% of flows (recurring UDP/ICMPv6 5-tuples), because fwdFlowId()/bwdFlowId() overwrite
#    the packet's ID as a side effect and the fork's replacement flow inherits the old
#    flow's orientation. -Dcic.sweep=false disables.
def flowgen(s):
    s = sub(s, "            } else if (flow.getProtocol() == ProtocolEnum.ICMP) {",
            "            } else if (flow.getProtocol() == ProtocolEnum.ICMP || flow.getProtocol() == ProtocolEnum.ICMPV6) {")
    s = sub(s, "        long currentTimestamp = packet.getTimeStamp();\n        String id;\n",
            "        long currentTimestamp = packet.getTimeStamp();\n        String id;\n"
            "        if (SWEEP && currentTimestamp - lastSweep > SWEEP_EVERY_US) {\n"
            "            sweep(currentTimestamp);\n"
            "            lastSweep = currentTimestamp;\n"
            "        }\n")
    s = sub(s, "        } else { // not part of an existing flow\n",
            "        } else { // not part of an existing flow\n"
            "            if (resumeFromStub(packet, currentTimestamp)) {\n"
            "                return;\n"
            "            }\n")
    return sub(s, "    public void addFlowListener(FlowGenListener listener) {", '''    private static final boolean SWEEP = Boolean.parseBoolean(System.getProperty("cic.sweep", "true"));
    private static final long SWEEP_EVERY_US = 10000000L;
    private static final long SWEEP_IDLE_US = RecentTcpPackets.WINDOW_US;
    private static final long TCP_STUB_IDLE_US = 3600000000L;
    private long lastSweep = 0L;
    private final HashMap<String, Stub> stubs = new HashMap<>();

    /** What the next packet of a written-out TCP/UDP flow continues from. */
    private static final class Stub {
        final byte[] src, dst;
        final int srcPort, dstPort;
        final ProtocolEnum protocol;
        final boolean readyForTermination;
        final long lastSeen, cumulativeDuration;

        Stub(BasicFlow f) {
            src = f.getSrc();
            dst = f.getDst();
            srcPort = f.getSrcPort();
            dstPort = f.getDstPort();
            protocol = f.getProtocol();
            readyForTermination = f.getTcpFlowState() == TcpFlowState.READY_FOR_TERMINATION;
            lastSeen = f.getLastSeen();
            cumulativeDuration = f.getCumulativeConnectionDuration();
        }
    }

    private void sweep(long now) {
        Iterator<Map.Entry<String, BasicFlow>> it = currentFlows.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, BasicFlow> e = it.next();
            BasicFlow flow = e.getValue();
            if (now - flow.getFlowStartTime() <= flowTimeOut || now - flow.getLastSeen() <= SWEEP_IDLE_US) {
                continue;
            }
            // As addPacket does when the flow's next packet arrives after the timeout.
            if (TCP_UDP_LIST_FILTER.contains(flow.getProtocol())) {
                updateTcpUdpCxnDuration(flow);
                stubs.put(e.getKey(), new Stub(flow));
            }
            if (mListener != null) {
                mListener.onFlowGenerated(flow);
            } else {
                finishedFlows.put(getFlowCount(), flow);
            }
            it.remove();
        }
        Iterator<Stub> st = stubs.values().iterator();
        while (st.hasNext()) {
            Stub s = st.next();
            long idle = now - s.lastSeen;
            if ((s.protocol == ProtocolEnum.UDP && idle > flowTimeOut) || idle > TCP_STUB_IDLE_US) {
                st.remove();
            }
        }
    }

    /** Rebuilds the flow addPacket's timeout branch would have created from the swept flow. */
    private boolean resumeFromStub(BasicPacketInfo packet, long currentTimestamp) {
        String id = packet.fwdFlowId();
        Stub s = stubs.remove(id);
        if (s == null) {
            id = packet.bwdFlowId();
            s = stubs.remove(id);
        }
        if (s == null) {
            return false;
        }
        boolean createNewUdpFlow = s.protocol == ProtocolEnum.UDP && currentTimestamp - s.lastSeen > this.flowTimeOut;
        if ((s.readyForTermination && packet.hasFlagSYN()) || createNewUdpFlow
                || !TCP_UDP_LIST_FILTER.contains(packet.getProtocol())) {
            if (packet.hasFlagSYN() && packet.hasFlagACK()) {
                currentFlows.put(id, new BasicFlow(bidirectional, packet, packet.getDst(), packet.getSrc(), packet.getDstPort(),
                        packet.getSrcPort(), this.flowActivityTimeOut));
            } else {
                currentFlows.put(id, new BasicFlow(bidirectional, packet, packet.getSrc(), packet.getDst(), packet.getSrcPort(),
                        packet.getDstPort(), this.flowActivityTimeOut));
            }
        } else {
            // The swept flow was idle past the retransmission window, so its memory would be empty by now.
            BasicFlow newFlow = new BasicFlow(bidirectional, packet, s.src, s.dst, s.srcPort, s.dstPort,
                    this.flowActivityTimeOut, new RecentTcpPackets());
            newFlow.setCumulativeConnectionDuration(s.cumulativeDuration + (currentTimestamp - s.lastSeen));
            currentFlows.put(id, newFlow);
        }
        return true;
    }

    /** At end of input: every open flow through the listener, as dumpLabeledCurrentFlow writes them to a file. */
    public long flushCurrentFlows() {
        long total = 0;
        for (BasicFlow flow : currentFlows.values()) {
            if (flow.packetCount() >= 1) {
                if (TCP_UDP_LIST_FILTER.contains(flow.getProtocol())) {
                    updateTcpUdpCxnDuration(flow);
                }
                if (mListener != null) {
                    mListener.onFlowGenerated(flow);
                } else {
                    finishedFlows.put(getFlowCount(), flow);
                }
                total++;
            }
        }
        currentFlows.clear();
        return total;
    }

    public void addFlowListener(FlowGenListener listener) {''')


edit("jnetpcap/FlowGenerator.java", flowgen)

edit("jnetpcap/ProtocolEnum.java", lambda s: sub(s, "    SCTP(132);", "    SCTP(132),\n    ICMPV6(58);"))


# 4. IPv6 path, broken in every CICFlowMeter (and off by default): timestamps in
#    milliseconds where IPv4 uses microseconds, no TCP flags/window/retransmission
#    tracking, UDP header length read from the TCP header, no ICMPv6. Mirror the IPv4 path.
def reader(s):
    # Live code only: the IPv4 path keeps the old millisecond call as a comment.
    s, n = re.subn(r"^(\s*)packetInfo\.setTimeStamp\(packet\.getCaptureHeader\(\)\.timestampInMillis\(\)\);",
                   r"\1packetInfo.setTimeStamp(packet.getCaptureHeader().timestampInMicros());", s, flags=re.M)
    if n < 1:
        sys.exit("no millisecond timestamps found")
    print(f"  millisecond timestamps fixed: {n}")
    a = s.index("private BasicPacketInfo getIpv6Info(PcapPacket packet){")
    b = s.index("private BasicPacketInfo getVPNInfo(PcapPacket packet){")
    v6 = s[a:b]
    v6 = resub(v6, r"if\(packet\.hasHeader\(this\.tcp\)\)\{",
               "if (this.ipv6.next() == 58) {\n"
               "\t\t\t\t\t// ICMPv6 first, as on IPv4: error messages embed the original TCP/UDP header.\n"
               "\t\t\t\t\tint icmpOffset = this.ipv6.getOffset() + this.ipv6.getHeaderLength();\n"
               "\t\t\t\t\tpacketInfo.setProtocol(ProtocolEnum.ICMPV6);\n"
               "\t\t\t\t\tpacketInfo.setSrcPort(0);\n"
               "\t\t\t\t\tpacketInfo.setDstPort(0);\n"
               "\t\t\t\t\tpacketInfo.setIcmpType(packet.getUByte(icmpOffset));\n"
               "\t\t\t\t\tpacketInfo.setIcmpCode(packet.getUByte(icmpOffset + 1));\n"
               "\t\t\t\t} else if(packet.hasHeader(this.tcp)){")
    v6 = resub(v6, r"(packetInfo\.setHeaderBytes\(tcp\.getHeaderLength\(\)\);)(\s*)(packetInfo\.setProtocol\(ProtocolEnum\.TCP\);)",
               r"\1\2\3\2packetInfo.setTCPWindow(tcp.window());"
               r"\2packetInfo.setFlagFIN(tcp.flags_FIN());\2packetInfo.setFlagPSH(tcp.flags_PSH());"
               r"\2packetInfo.setFlagURG(tcp.flags_URG());\2packetInfo.setFlagSYN(tcp.flags_SYN());"
               r"\2packetInfo.setFlagACK(tcp.flags_ACK());\2packetInfo.setFlagECE(tcp.flags_ECE());"
               r"\2packetInfo.setFlagCWR(tcp.flags_CWR());\2packetInfo.setFlagRST(tcp.flags_RST());"
               r"\2packetInfo.setTcpRetransmissionDTO(new TcpRetransmissionDTO("
               r"\2\t\tthis.ipv6.source(), tcp.seq(), tcp.ack(), tcp.getPayloadLength(),"
               r"\2\t\ttcp.window(), packet.getCaptureHeader().timestampInMicros()));")
    v6 = resub(v6, r"packetInfo\.setHeaderBytes\(tcp\.getHeaderLength\(\)\);(\s*)packetInfo\.setProtocol\(ProtocolEnum\.UDP\);",
               r"packetInfo.setHeaderBytes(udp.getHeaderLength());\1packetInfo.setProtocol(ProtocolEnum.UDP);")
    return s[:a] + v6 + s[b:]


edit("jnetpcap/PacketReader.java", reader)
print("patched huang 59fe291: cmd, basicflow, retrans, sweep+stubs, icmpv6, ipv6 path")
