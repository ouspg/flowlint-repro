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


# 5. Frames that are not IPv6 reach the IPv6 path once it is on. An IPv4 protocol missing
#    from jnetpcap's Ip4Type enum (OSPF) makes typeEnum() return null and the switch on it
#    throw; the catch re-scans the frame as if it began with an IP header and returns null,
#    and getIpv6Info then reads an "IPv6 header" at frame offset 0: one protocol-0 flow per
#    packet with MAC/IPv4 bytes as addresses. Non-IP frames (LLDP) end up there too. Read the
#    IPv4 protocol byte instead of the enum, require IP version 6 on the IPv6 path, and walk
#    hop-by-hop/routing/destination-options/first-fragment headers so that MLD (ICMPv6 behind
#    hop-by-hop) is ICMPv6 rather than protocol 0, and so that a non-first fragment is
#    protocol 0 (as on IPv4) instead of UDP/TCP with payload bytes as ports.
def nonv6(s):
    s = resub(s, r"Ip4\.Ip4Type ip4Type = this\.ipv4\.typeEnum\(\);\s*switch \(ip4Type\) \{.*?"
                 r"ip4Type\.getDescription\(\)\);\s*break;\s*\}",
              "int ip4Proto = packet.getUByte(this.ipv4.getOffset() + 9);\n"
              "\t\t\t\t\tif (ip4Proto == 2) {\n"
              "\t\t\t\t\t\tpacketInfo.setProtocol(ProtocolEnum.IGMP);\n"
              "\t\t\t\t\t} else {\n"
              "\t\t\t\t\t\tlogger.debug(\"Currently unsupported Ip4 protocol: {}\", ip4Proto);\n"
              "\t\t\t\t\t}", flags=re.S)
    a = s.index("private BasicPacketInfo getIpv6Info(PcapPacket packet){")
    b = s.index("private BasicPacketInfo getVPNInfo(PcapPacket packet){")
    v6 = s[a:b]
    v6 = sub(v6, "if(packet.hasHeader(ipv6)){",
             "if(packet.hasHeader(ipv6) && (packet.getUByte(this.ipv6.getOffset()) >> 4) == 6){")
    v6 = sub(v6, "if (this.ipv6.next() == 58) {\n"
                 "\t\t\t\t\t// ICMPv6 first, as on IPv4: error messages embed the original TCP/UDP header.\n"
                 "\t\t\t\t\tint icmpOffset = this.ipv6.getOffset() + this.ipv6.getHeaderLength();\n",
             "int nh = this.ipv6.next();\n"
             "\t\t\t\tint l4 = this.ipv6.getOffset() + 40;\n"
             "\t\t\t\tfor (int i = 0; i < 8 && (nh == 0 || nh == 43 || nh == 60 || nh == 44) && l4 + 8 <= packet.size(); i++) {\n"
             "\t\t\t\t\tif (nh == 44) {\n"
             "\t\t\t\t\t\tif ((packet.getUShort(l4 + 2) & 0xFFF8) != 0) break; // non-first fragment: no L4 header\n"
             "\t\t\t\t\t\tnh = packet.getUByte(l4);\n"
             "\t\t\t\t\t\tl4 += 8;\n"
             "\t\t\t\t\t} else {\n"
             "\t\t\t\t\t\tint next = packet.getUByte(l4);\n"
             "\t\t\t\t\t\tl4 += (packet.getUByte(l4 + 1) + 1) * 8;\n"
             "\t\t\t\t\t\tnh = next;\n"
             "\t\t\t\t\t}\n"
             "\t\t\t\t}\n"
             "\t\t\t\tif (nh == 44) {\n"
             "\t\t\t\t\t// Non-first fragment: jnetpcap reads its payload as a TCP/UDP header. Protocol 0\n"
             "\t\t\t\t\t// and no ports, as on IPv4.\n"
             "\t\t\t\t} else if (nh == 58 && l4 + 2 <= packet.size()) {\n"
             "\t\t\t\t\t// ICMPv6 first, as on IPv4: error messages embed the original TCP/UDP header.\n"
             "\t\t\t\t\tint icmpOffset = l4;\n")
    return s[:a] + v6 + s[b:]


edit("jnetpcap/PacketReader.java", nonv6)


# 6. Protocol numbers. ProtocolEnum knows only ICMP, IGMP, TCP, UDP, SCTP and ICMPv6, so
#    every other protocol (OSPF, ESP, GRE, PIM, VRRP, OSPFv3, a non-first IPv6 fragment)
#    is written as protocol 0, and two such flows between the same hosts merge. Make it a
#    class with the same constants plus of(n) for any other number (code compares with
#    ==, lists the constants and reads .val; nothing switches on it), and set the IPv4
#    protocol byte or the IPv6 next header where no branch matched, as in the fixed stock
#    branch (patch_cic.py step 8). A TCP/UDP/ICMP packet whose header did not decode
#    (cut short by the snap length, or a later fragment) stays protocol 0: labelled TCP
#    without a TCP header, the flow logic would read retransmission fields that were never set.
PROTO = """package cic.cs.unb.ca.jnetpcap;

import java.util.concurrent.ConcurrentHashMap;

/** IP protocol number; the named constants are the ones the flow logic tests for. */
public final class ProtocolEnum {

    public static final ProtocolEnum DEFAULT = new ProtocolEnum(0);
    public static final ProtocolEnum ICMP = new ProtocolEnum(1);
    public static final ProtocolEnum IGMP = new ProtocolEnum(2);
    public static final ProtocolEnum TCP = new ProtocolEnum(6);
    public static final ProtocolEnum UDP = new ProtocolEnum(17);
    public static final ProtocolEnum SCTP = new ProtocolEnum(132);
    public static final ProtocolEnum ICMPV6 = new ProtocolEnum(58);

    private static final ConcurrentHashMap<Integer, ProtocolEnum> OTHERS = new ConcurrentHashMap<>();

    public final int val;

    private ProtocolEnum(int num) {
        this.val = num;
    }

    /** Protocol of a packet no decoding branch took: 0 for TCP, UDP, ICMP and ICMPv6, whose
     *  header was missing or cut short (the flow logic treats them specially), else the
     *  number. SCTP keeps 132: the IPv6 path has no SCTP branch. */
    public static ProtocolEnum undecoded(int num) {
        switch (num) {
            case 1: case 6: case 17: case 58: return DEFAULT;
            default: return of(num);
        }
    }

    /** The constant for a known number, else one shared instance per number, so == works. */
    public static ProtocolEnum of(int num) {
        switch (num) {
            case 0: return DEFAULT;
            case 1: return ICMP;
            case 2: return IGMP;
            case 6: return TCP;
            case 17: return UDP;
            case 132: return SCTP;
            case 58: return ICMPV6;
            default: return OTHERS.computeIfAbsent(num, ProtocolEnum::new);
        }
    }
}
"""
(J / "jnetpcap/ProtocolEnum.java").write_text(PROTO)


def protonums(s):
    s = sub(s, 'logger.debug("Currently unsupported Ip4 protocol: {}", ip4Proto);',
            'logger.debug("Currently unsupported Ip4 protocol: {}", ip4Proto);\n'
            '\t\t\t\t\t\tpacketInfo.setProtocol(ProtocolEnum.undecoded(ip4Proto));')
    a = s.index("private BasicPacketInfo getIpv6Info(PcapPacket packet){")
    b = s.index("private BasicPacketInfo getVPNInfo(PcapPacket packet){")
    v6 = s[a:b]
    v6 = sub(v6, "// Non-first fragment: jnetpcap reads its payload as a TCP/UDP header. Protocol 0\n"
                 "\t\t\t\t\t// and no ports, as on IPv4.\n",
             "// Non-first fragment: jnetpcap reads its payload as a TCP/UDP header. No ports;\n"
             "\t\t\t\t\t// the protocol is the fragment header's number.\n"
             "\t\t\t\t\tpacketInfo.setProtocol(ProtocolEnum.of(44));\n")
    # A first fragment whose TCP/UDP header jnetpcap does not decode behind the fragment
    # header gets the fragment header's number, as the non-first fragments do.
    v6 = sub(v6, "int nh = this.ipv6.next();\n", "int nh = this.ipv6.next();\n\t\t\t\tboolean frag = false;\n")
    v6 = sub(v6, "\t\t\t\t\t\tnh = packet.getUByte(l4);\n\t\t\t\t\t\tl4 += 8;\n",
             "\t\t\t\t\t\tnh = packet.getUByte(l4);\n\t\t\t\t\t\tl4 += 8;\n\t\t\t\t\t\tfrag = true;\n")
    v6 = resub(v6, r"(packetInfo\.setProtocol\(ProtocolEnum\.UDP\);\n\t\t\t\t\})",
               r"\1 else {\n\t\t\t\t\tpacketInfo.setProtocol(frag ? ProtocolEnum.of(44) : ProtocolEnum.undecoded(nh));\n\t\t\t\t}")
    return s[:a] + v6 + s[b:]


edit("jnetpcap/PacketReader.java", protonums)
print("patched huang 59fe291: cmd, basicflow, retrans, sweep+stubs, icmpv6, ipv6 path, non-ipv6 frames, protocol numbers")
