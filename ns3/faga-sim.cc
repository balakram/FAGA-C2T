/*
 * FAGA-C2T (revised protocol) -- ns-3 simulation of Phase 3 and Phase 4 under
 * fixed LA capacity, packet loss and membership churn, against the simpler
 * baseline (per-member unicast key delivery). Written December 2026.
 *
 * What is simulated
 *   - Real UDP/IPv6 packets with the exact on-air sizes of the protocol
 *     (M1 91 B, M2 179 B, M3 114 B, broadcast GKD 42+76k B, unicast GKD 150 B,
 *     ACK 42 B); IPv6 and 6LoWPAN fragmentation are done by ns-3.
 *   - Links: IEEE 802.11n (2.4 GHz, one AP = the LA) or IEEE 802.15.4 with
 *     6LoWPAN (star, LA = PAN coordinator). Loss: a packet-level receive error
 *     model with probability p on every node, so unicast frames are recovered
 *     by MAC retransmissions and broadcast frames are not.
 *   - The LA is a single FIFO server (fixed capacity); every LA operation
 *     (process M1, verify M3, build an epoch, verify an ACK) occupies it for a
 *     service time given on the command line (measured on the real LA).
 *   - Devices are single FIFO servers with the ESP32 times of Table 13 and of
 *     the Wi-Fi experiment (given on the command line).
 *   - Protocol rules of Sec. 4 / Table 6: join batching T_batch = 1 s, ACK
 *     backoff U[0, T_bo = 0.5 s] for broadcast frames, unicast resend after
 *     T_ack = 2 s at most R = 3 times, then removal of the member.
 *
 * Simulation assumptions (not specified by the protocol)
 *   - A device that receives no M2 within T_auth = 2 s restarts Phase 3; a
 *     device that holds no group key T_wait = 10 s after sending M3, or that
 *     finds itself missing from a broadcast frame, restarts Phase 3.
 *   - A device answers a retransmission of its current epoch with its stored
 *     ACK (otherwise a lost ACK would always lead to removal).
 *   - Leaves are announced to the LA, which starts a new epoch at once.
 *
 * Schemes
 *   faga      broadcast if the frame fits one datagram (Wi-Fi, k <= 18), else unicast;
 *             always unicast on 802.15.4 (Sec. 4)
 *   unicast   the simpler baseline: per-member unicast key frames
 *   broadcast one broadcast frame for every k (used to test the Sec. 6.3 claim)
 */
#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/wifi-module.h"
#include "ns3/lr-wpan-module.h"
#include "ns3/sixlowpan-module.h"
#include <fstream>
#include <map>
#include <set>
#include <vector>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("FagaSim");

/* ------------------------------------------------------------ parameters */
static std::string g_link = "wifi", g_scheme = "faga", g_out = "run";
static uint32_t g_n = 10;
static double g_loss = 0.0, g_sim = 300, g_churn = 0.0, g_offMean = 60, g_bootWin = 1.0;
static uint16_t PORT = 50000;
/* device times (ms): mean, sd -- defaults from Table 13 (ESP32, 240 MHz) */
static double d_m1 = 50.69, d_m1sd = 0.44, d_m23 = 380.14, d_m23sd = 0.90;
static double d_ep0 = 1.03, d_epk = 0.0;      /* device epoch cost = d_ep0 + d_epk*k  (ms) */
static double d_uni = 1.03;                    /* device cost of a unicast GKD frame (ms)   */
/* LA times (ms): to be set from la_log.csv of the real LA */
static double l_m1 = 4.0, l_m3 = 2.7, l_ep0 = 0.1, l_epk = 0.05, l_ack = 0.05;
/* protocol parameters (Table 6) and simulation assumptions */
static const double T_BATCH = 1.0, T_BO = 0.5, T_ACK = 2.0, T_AUTH = 2.0, T_WAIT = 10.0;
static const uint32_t R_MAX = 3;
static const double T_START = 5.0;             /* devices start after association / ND */

enum { M1 = 1, M2, M3, GKD, ACK };
static const uint32_t SZ_M1 = 91, SZ_M2 = 179, SZ_M3 = 114, SZ_GKDU = 150, SZ_ACK = 42;
static uint32_t SzB(uint32_t k) { return 42 + 76 * k; }

static Ptr<NormalRandomVariable> g_norm;
static Ptr<UniformRandomVariable> g_uni;
static Ptr<ExponentialRandomVariable> g_exp;
static double Draw(double mean, double sd)
{
    if (sd <= 0) return mean;
    double x = g_norm->GetValue(mean, sd * sd);
    return x < mean * 0.5 ? mean * 0.5 : x;
}

/* ---------------------------------------------------------------- output */
static std::ofstream g_ev;
static std::map<std::string, uint64_t> g_bytes, g_count;     /* app payload by message */
static uint64_t g_phyFrames = 0, g_phyBytes = 0;
static void Count(const std::string &m, uint32_t n) { g_bytes[m] += n; g_count[m]++; }
static void PhyTx(Ptr<const Packet> p)
{
    if (Simulator::Now().GetSeconds() < T_START) return;
    g_phyFrames++; g_phyBytes += p->GetSize();
}
static void WifiPhyTx(Ptr<const Packet> p, double) { PhyTx(p); }

/* ------------------------------------------------------- FIFO server */
struct Server {
    Time busyUntil = Seconds(0);
    double busy = 0;
    void Run(double ms, std::function<void()> f)
    {
        Time start = std::max(Simulator::Now(), busyUntil);
        busyUntil = start + MicroSeconds((int64_t)(ms * 1000));
        if (start >= Seconds(T_START)) busy += ms / 1000.0;
        Simulator::Schedule(busyUntil - Simulator::Now(), f);
    }
};

/* ------------------------------------------------------- wire helpers */
static Ptr<Packet> Mk(uint8_t type, uint32_t size, uint32_t dev, uint64_t eps = 0, uint32_t attempt = 0)
{
    std::vector<uint8_t> b(size, 0);
    b[0] = type; b[1] = 2;
    /* identity field at bytes 2..17 (device index); epoch at 18..25 for GKD/ACK;
       for M2 the attempt number stands in for N_F (a stale M2 fails sid verification) */
    std::memcpy(&b[2], &dev, 4);
    if (type == GKD || type == ACK) std::memcpy(&b[18], &eps, 8);
    if (type == M2) std::memcpy(&b[18], &attempt, 4);
    return Create<Packet>(b.data(), size);
}

/* =================================================================== state */
struct Dev {
    uint32_t i;
    Ptr<Socket> s;
    Address addr;
    Server cpu;
    enum St { OFF, AUTH, WAITKEY, MEMBER } st = OFF;
    uint32_t attempt = 0, attempts = 0;
    double tJoin = 0;
    uint64_t epoch = 0;
    EventId timer;
};
static std::vector<Dev> D;
static Ptr<Socket> laSock, laMcast;
static Address mcastAddr;
static Ipv6Address laAddr;
static Server LA;

/* LA view */
static std::map<uint32_t, uint32_t> pending;   /* device -> attempt awaiting M3 */
static std::set<uint32_t> members;              /* devices with a pairwise session */
static uint64_t eps = 0;
struct Epoch { uint64_t e; uint32_t k; bool bcast; double t0; std::set<uint32_t> unacked; uint32_t round = 0;
               uint32_t resends = 0, removed = 0, firstMiss = 0; bool done = false; EventId timer; };
static Epoch cur;
static bool batchPending = false;
static bool LinkIsWifi() { return g_link == "wifi"; }

static void SendTo(Ptr<Socket> s, Ptr<Packet> p, const Address &a, const std::string &m)
{
    Count(m, p->GetSize());
    int r = s->SendTo(p, 0, a);
    if (r < 0 && getenv("FAGA_DEBUG")) std::cerr << Simulator::Now().GetSeconds() << " send " << m << " failed errno=" << s->GetErrno() << "\n";
}

static void DevStartAuth(uint32_t i);
static void StartEpoch(const char *why);

/* ------------------------------------------------------------- LA side */
static void EpochFinish()
{
    if (cur.done) return;
    cur.done = true;
    g_ev << "epoch," << cur.e << "," << cur.k << "," << (cur.bcast ? "bcast" : "unicast") << ","
         << cur.t0 << "," << Simulator::Now().GetSeconds() << "," << cur.resends << "," << cur.removed << "," << cur.firstMiss << ",complete\n";
}

static void EpochTimer()
{
    if (cur.done) return;
    if (cur.round == 0) cur.firstMiss = cur.unacked.size();
    if (cur.unacked.empty()) { EpochFinish(); return; }
    if (cur.round >= R_MAX) {                                  /* remove members that never acknowledged */
        for (uint32_t i : cur.unacked) { members.erase(i); cur.removed++; }
        cur.unacked.clear();
        EpochFinish();
        return;
    }
    cur.round++;
    std::vector<uint32_t> todo(cur.unacked.begin(), cur.unacked.end());
    uint64_t e = cur.e;
    LA.Run(l_epk * todo.size(), [todo, e]() {                 /* re-encrypting entries */
        if (cur.e != e) return;
        for (uint32_t i : todo) { SendTo(laSock, Mk(GKD, SZ_GKDU, i, e), D[i].addr, "GKD_resend"); cur.resends++; }
        cur.timer = Simulator::Schedule(Seconds(T_ACK), &EpochTimer);
    });
}

static void StartEpoch(const char *why)
{
    batchPending = false;
    if (!cur.done && cur.e) {                                 /* superseded by a newer epoch */
        cur.timer.Cancel(); cur.done = true;
        g_ev << "epoch," << cur.e << "," << cur.k << "," << (cur.bcast ? "bcast" : "unicast") << ","
             << cur.t0 << "," << Simulator::Now().GetSeconds() << "," << cur.resends << "," << cur.removed << "," << (cur.round ? cur.firstMiss : cur.unacked.size()) << ",superseded\n";
    }
    if (members.empty()) return;
    cur = Epoch();
    cur.e = ++eps; cur.k = members.size(); cur.t0 = Simulator::Now().GetSeconds();
    cur.unacked = members;
    bool fits = SzB(cur.k) <= 1452;
    cur.bcast = g_scheme == "broadcast" || (g_scheme == "faga" && LinkIsWifi() && fits);
    std::vector<uint32_t> mem(members.begin(), members.end());
    uint64_t e = cur.e; bool bc = cur.bcast; uint32_t k = cur.k;
    LA.Run(l_ep0 + l_epk * k, [mem, e, bc, k]() {
        if (cur.e != e) return;
        if (bc) {
            std::vector<uint8_t> b(SzB(k), 0);
            b[0] = GKD; b[1] = 2; std::memcpy(&b[18], &e, 8);
            for (uint32_t j = 0; j < k; j++) std::memcpy(&b[42 + 76 * j], &mem[j], 4);
            Ptr<Packet> p = Create<Packet>(b.data(), b.size());
            SendTo(laMcast, p, mcastAddr, "GKD_bcast");
        } else {
            for (uint32_t i : mem) SendTo(laSock, Mk(GKD, SZ_GKDU, i, e), D[i].addr, "GKD_unicast");
        }
        cur.timer = Simulator::Schedule(Seconds(T_ACK), &EpochTimer);
    });
    (void)why;
}

static void LaRecv(Ptr<Socket> s)
{
    Address from;
    Ptr<Packet> p;
    while ((p = s->RecvFrom(from))) {
        uint8_t b[64]; p->CopyData(b, 26);
        uint32_t i; std::memcpy(&i, b + 2, 4);
        if (i >= D.size()) continue;
        if (b[0] == M1) {
            LA.Run(Draw(l_m1, 0), [i]() {
                uint32_t a = D[i].attempt;          /* the attempt that sent this M1 */
                pending[i] = a;
                SendTo(laSock, Mk(M2, SZ_M2, i, 0, a), D[i].addr, "M2");
            });
        } else if (b[0] == M3) {
            LA.Run(Draw(l_m3, 0), [i]() {
                if (!pending.count(i)) return;
                pending.erase(i);
                members.insert(i);
                g_ev << "auth," << i << "," << D[i].tJoin << "," << Simulator::Now().GetSeconds() << "," << D[i].attempts << "\n";
                if (!batchPending) { batchPending = true; Simulator::Schedule(Seconds(T_BATCH), &StartEpoch, "join"); }
            });
        } else if (b[0] == ACK) {
            uint64_t e; std::memcpy(&e, b + 18, 8);
            LA.Run(l_ack, [i, e]() {
                if (cur.e != e || cur.done) return;
                cur.unacked.erase(i);
                if (cur.unacked.empty()) { cur.timer.Cancel(); EpochFinish(); }
            });
        }
    }
}

/* --------------------------------------------------------- device side */
static void DevTimeout(uint32_t i)
{
    Dev &d = D[i];
    if (d.st == Dev::AUTH || d.st == Dev::WAITKEY) DevStartAuth(i);
}

static void DevStartAuth(uint32_t i)
{
    Dev &d = D[i];
    if (d.st == Dev::OFF || d.st == Dev::MEMBER) { d.tJoin = Simulator::Now().GetSeconds(); d.attempts = 0; }
    d.st = Dev::AUTH; d.attempt++; d.attempts++;
    uint32_t a = d.attempt;
    d.timer.Cancel();
    d.cpu.Run(Draw(d_m1, d_m1sd), [i, a]() {
        Dev &d = D[i];
        if (d.st != Dev::AUTH || d.attempt != a) return;
        SendTo(d.s, Mk(M1, SZ_M1, i), Inet6SocketAddress(laAddr, PORT), "M1");
        d.timer = Simulator::Schedule(Seconds(T_AUTH), &DevTimeout, i);
    });
}

static void DevSendAck(uint32_t i, uint64_t e)
{
    SendTo(D[i].s, Mk(ACK, SZ_ACK, i, e), Inet6SocketAddress(laAddr, PORT), "ACK");
}

static void DevRecv(Ptr<Socket> s)
{
    Address from;
    Ptr<Packet> p;
    while ((p = s->RecvFrom(from))) {
        uint32_t n = p->GetSize();
        std::vector<uint8_t> b(n); p->CopyData(b.data(), n);
        uint32_t i; std::memcpy(&i, &b[2], 4);
        if (b[0] == M2) {
            if (i >= D.size()) continue;
            uint32_t a; std::memcpy(&a, &b[18], 4);
            Dev &d = D[i];
            if (d.st != Dev::AUTH || a != d.attempt) continue;    /* stale M2: sid would not verify */
            d.timer.Cancel();
            d.cpu.Run(Draw(d_m23, d_m23sd), [i, a]() {
                Dev &d = D[i];
                if (d.st != Dev::AUTH || d.attempt != a) return;
                SendTo(d.s, Mk(M3, SZ_M3, i), Inet6SocketAddress(laAddr, PORT), "M3");
                d.st = Dev::WAITKEY;
                d.timer = Simulator::Schedule(Seconds(T_WAIT), &DevTimeout, i);
            });
        } else if (b[0] == GKD) {
            uint64_t e; std::memcpy(&e, &b[18], 8);
            bool bc = n != SZ_GKDU;
            /* which devices does this frame address? */
            std::vector<uint32_t> who;
            if (bc) { uint32_t k = (n - 42) / 76; for (uint32_t j = 0; j < k; j++) { uint32_t x; std::memcpy(&x, &b[42 + 76 * j], 4); who.push_back(x); } }
            else who.push_back(i);
            /* the receiving socket belongs to exactly one device: find it */
            uint32_t me = UINT32_MAX;
            for (auto &d : D) if (d.s == s) { me = d.i; break; }
            if (me == UINT32_MAX) continue;
            Dev &d = D[me];
            bool listed = std::find(who.begin(), who.end(), me) != who.end();
            if (d.st == Dev::OFF || d.st == Dev::AUTH) continue;
            if (!listed) { if (bc && d.st == Dev::MEMBER) DevStartAuth(me); continue; }
            if (e == d.epoch) {                                      /* retransmission: stored ACK */
                Simulator::Schedule(Seconds(bc ? g_uni->GetValue(0, T_BO) : 0), &DevSendAck, me, e);
                continue;
            }
            if (e < d.epoch) continue;
            uint32_t k = bc ? who.size() : 1;
            double c = bc ? d_ep0 + d_epk * k : d_uni;
            d.cpu.Run(c, [me, e, bc]() {
                Dev &d = D[me];
                if (e <= d.epoch || d.st == Dev::OFF) return;
                d.epoch = e;
                if (d.st == Dev::WAITKEY) {
                    d.timer.Cancel();
                    g_ev << "join," << me << "," << d.tJoin << "," << Simulator::Now().GetSeconds() << "," << d.attempts << "\n";
                }
                d.st = Dev::MEMBER;
                Simulator::Schedule(Seconds(bc ? g_uni->GetValue(0, T_BO) : 0), &DevSendAck, me, e);
            });
        }
    }
}

/* --------------------------------------------------------------- churn */
static void Rejoin(uint32_t i) { DevStartAuth(i); }
static void ChurnEvent()
{
    std::vector<uint32_t> mem;
    for (auto &d : D) if (d.st == Dev::MEMBER) mem.push_back(d.i);
    if (!mem.empty()) {
        uint32_t i = mem[g_uni->GetInteger(0, mem.size() - 1)];
        D[i].st = Dev::OFF; D[i].timer.Cancel(); D[i].epoch = 0;
        members.erase(i); pending.erase(i);
        g_ev << "leave," << i << "," << Simulator::Now().GetSeconds() << "\n";
        StartEpoch("leave");
        Simulator::Schedule(Seconds(g_exp->GetValue(g_offMean, 0)), &Rejoin, i);
    }
    Simulator::Schedule(Seconds(g_exp->GetValue(1.0 / g_churn, 0)), &ChurnEvent);
}

/* ================================================================ main */
int main(int argc, char **argv)
{
    uint32_t run = 1;
    CommandLine cmd;
    cmd.AddValue("link", "wifi | lrwpan", g_link);
    cmd.AddValue("scheme", "faga | unicast | broadcast", g_scheme);
    cmd.AddValue("n", "number of devices", g_n);
    cmd.AddValue("loss", "packet error probability at every receiver", g_loss);
    cmd.AddValue("simTime", "simulated time after start (s)", g_sim);
    cmd.AddValue("churn", "leave events per second (0 = no churn)", g_churn);
    cmd.AddValue("offMean", "mean offline time before rejoining (s)", g_offMean);
    cmd.AddValue("bootWindow", "devices start Phase 3 uniformly within this window (s)", g_bootWin);
    cmd.AddValue("run", "RNG run number", run);
    cmd.AddValue("out", "output file prefix", g_out);
    cmd.AddValue("dM1", "device: create M1 (ms)", d_m1);
    cmd.AddValue("dM23", "device: process M2, create M3 (ms)", d_m23);
    cmd.AddValue("dEp0", "device: epoch cost, constant part (ms)", d_ep0);
    cmd.AddValue("dEpK", "device: epoch cost per member (ms)", d_epk);
    cmd.AddValue("dUni", "device: unicast GKD frame (ms)", d_uni);
    cmd.AddValue("lM1", "LA: process M1, create M2 (ms)", l_m1);
    cmd.AddValue("lM3", "LA: verify M3 (ms)", l_m3);
    cmd.AddValue("lEp0", "LA: epoch build, constant part (ms)", l_ep0);
    cmd.AddValue("lEpK", "LA: epoch build per member (ms)", l_epk);
    cmd.AddValue("lAck", "LA: verify one ACK (ms)", l_ack);
    cmd.Parse(argc, argv);

    RngSeedManager::SetSeed(20261206);
    RngSeedManager::SetRun(run);
    g_norm = CreateObject<NormalRandomVariable>();
    g_uni = CreateObject<UniformRandomVariable>();
    g_exp = CreateObject<ExponentialRandomVariable>();
    Config::SetDefault("ns3::Icmpv6L4Protocol::DAD", BooleanValue(false));

    NodeContainer la, dev;
    la.Create(1); dev.Create(g_n);
    NodeContainer all(la, dev);

    MobilityHelper mob;
    Ptr<ListPositionAllocator> pos = CreateObject<ListPositionAllocator>();
    pos->Add(Vector(0, 0, 0));
    Ptr<UniformRandomVariable> ru = CreateObject<UniformRandomVariable>();
    double radius = LinkIsWifi() ? 15.0 : 8.0;
    for (uint32_t i = 0; i < g_n; i++) {
        double r = radius * std::sqrt(ru->GetValue(0.04, 1)), a = ru->GetValue(0, 2 * M_PI);
        pos->Add(Vector(r * std::cos(a), r * std::sin(a), 0));
    }
    mob.SetPositionAllocator(pos);
    mob.SetMobilityModel("ns3::ConstantPositionMobilityModel");
    mob.Install(all);

    LrWpanHelper lr;          /* must outlive the simulation: its destructor disposes the channel */
    NetDeviceContainer ipDevs;
    if (LinkIsWifi()) {
        YansWifiChannelHelper ch = YansWifiChannelHelper::Default();
        YansWifiPhyHelper phy; phy.SetChannel(ch.Create());
        WifiHelper wifi; wifi.SetStandard(WIFI_STANDARD_80211n);
        wifi.SetRemoteStationManager("ns3::IdealWifiManager");
        WifiMacHelper mac; Ssid ssid("faga");
        mac.SetType("ns3::ApWifiMac", "Ssid", SsidValue(ssid));
        NetDeviceContainer ap = wifi.Install(phy, mac, la);
        mac.SetType("ns3::StaWifiMac", "Ssid", SsidValue(ssid), "ActiveProbing", BooleanValue(false));
        NetDeviceContainer st = wifi.Install(phy, mac, dev);
        ipDevs.Add(ap); ipDevs.Add(st);
        for (uint32_t i = 0; i < ipDevs.GetN(); i++) {
            Ptr<RateErrorModel> e = CreateObject<RateErrorModel>();
            e->SetAttribute("ErrorRate", DoubleValue(g_loss));
            e->SetAttribute("ErrorUnit", StringValue("ERROR_UNIT_PACKET"));
            DynamicCast<WifiNetDevice>(ipDevs.Get(i))->GetPhy()->SetPostReceptionErrorModel(e);
            DynamicCast<WifiNetDevice>(ipDevs.Get(i))->GetPhy()->TraceConnectWithoutContext("PhyTxBegin", MakeCallback(&WifiPhyTx));
        }
    } else {
        NetDeviceContainer lrd = lr.Install(all);
        lr.CreateAssociatedPan(lrd, 0);
        for (uint32_t i = 0; i < lrd.GetN(); i++) {
            Ptr<RateErrorModel> e = CreateObject<RateErrorModel>();
            e->SetAttribute("ErrorRate", DoubleValue(g_loss));
            e->SetAttribute("ErrorUnit", StringValue("ERROR_UNIT_PACKET"));
            Ptr<LrWpanNetDevice> d = DynamicCast<LrWpanNetDevice>(lrd.Get(i));
            d->GetPhy()->SetMobility(all.Get(i)->GetObject<MobilityModel>());
            d->GetPhy()->SetPostReceptionErrorModel(e);
            d->GetPhy()->TraceConnectWithoutContext("PhyTxBegin", MakeCallback(&PhyTx));
            if (getenv("FAGA_DEBUG")) {
                d->GetPhy()->TraceConnectWithoutContext("PhyRxBegin", MakeBoundCallback(+[](uint32_t n, Ptr<const Packet> p) { std::cerr << Simulator::Now().GetSeconds() << " rxBegin node " << n << " " << p->GetSize() << "\n"; }, i));
                d->GetPhy()->TraceConnectWithoutContext("PhyTxBegin", MakeBoundCallback(+[](uint32_t n, Ptr<const Packet> p) { std::cerr << Simulator::Now().GetSeconds() << " txBegin node " << n << " " << p->GetSize() << "\n"; }, i));
            }
        }
        SixLowPanHelper six;
        ipDevs = six.Install(lrd);
    }
    InternetStackHelper inet; inet.SetIpv4StackInstall(false); inet.Install(all);
    Ipv6AddressHelper ip6; ip6.SetBase(Ipv6Address("2001:db8::"), Ipv6Prefix(64));
    Ipv6InterfaceContainer ifs = ip6.Assign(ipDevs);
    laAddr = ifs.GetAddress(0, 1);
    ifs.SetForwarding(0, false);
    if (getenv("FAGA_DEBUG")) { for (uint32_t i = 0; i < 3; i++) std::cerr << "addr " << i << " " << ifs.GetAddress(i, 0) << " " << ifs.GetAddress(i, 1) << "\n";
      Ipv6StaticRoutingHelper rh; Ptr<OutputStreamWrapper> w = Create<OutputStreamWrapper>(&std::cerr); rh.PrintRoutingTableAt(Seconds(6), dev.Get(0), w); }

    /* sockets */
    laSock = Socket::CreateSocket(la.Get(0), UdpSocketFactory::GetTypeId());
    laSock->Bind(Inet6SocketAddress(Ipv6Address::GetAny(), PORT));
    laSock->SetRecvCallback(MakeCallback(&LaRecv));
    laMcast = Socket::CreateSocket(la.Get(0), UdpSocketFactory::GetTypeId());
    laMcast->Bind6();
    laMcast->BindToNetDevice(ipDevs.Get(0));
    laMcast->SetAllowBroadcast(true);
    mcastAddr = Inet6SocketAddress(Ipv6Address::GetAllNodesMulticast(), PORT);
    D.resize(g_n);
    for (uint32_t i = 0; i < g_n; i++) {
        D[i].i = i;
        D[i].s = Socket::CreateSocket(dev.Get(i), UdpSocketFactory::GetTypeId());
        D[i].s->Bind(Inet6SocketAddress(Ipv6Address::GetAny(), PORT));
        D[i].s->SetRecvCallback(MakeCallback(&DevRecv));
        D[i].addr = Inet6SocketAddress(ifs.GetAddress(i + 1, 1), PORT);
        Simulator::Schedule(Seconds(T_START + ru->GetValue(0, g_bootWin)), &DevStartAuth, i);
    }
    if (g_churn > 0) Simulator::Schedule(Seconds(T_START + 60 + g_exp->GetValue(1.0 / g_churn, 0)), &ChurnEvent);

    g_ev.open(g_out + "_events.csv");
    g_ev << "# link=" << g_link << " scheme=" << g_scheme << " n=" << g_n << " loss=" << g_loss
         << " churn=" << g_churn << " run=" << run << "\n";
    static uint32_t c_phyrx = 0, c_macrx = 0, c_ip = 0, c_drop = 0;
    if (getenv("FAGA_DEBUG")) {
        Config::ConnectWithoutContextFailSafe("/NodeList/*/DeviceList/*/$ns3::LrWpanNetDevice/Phy/PhyRxBegin", MakeBoundCallback(+[](uint32_t *c, Ptr<const Packet>) { (*c)++; }, &c_phyrx));
        Config::ConnectWithoutContextFailSafe("/NodeList/0/DeviceList/*/$ns3::LrWpanNetDevice/Mac/MacRx", MakeBoundCallback(+[](uint32_t *c, Ptr<const Packet>) { (*c)++; }, &c_macrx));
        Config::ConnectWithoutContextFailSafe("/NodeList/*/DeviceList/*/$ns3::LrWpanNetDevice/Phy/PhyRxDrop", MakeBoundCallback(+[](uint32_t *c, Ptr<const Packet>) { (*c)++; }, &c_drop));
        Config::ConnectWithoutContextFailSafe("/NodeList/0/$ns3::Ipv6L3Protocol/Rx", MakeBoundCallback(+[](uint32_t *c, Ptr<const Packet>, Ptr<Ipv6>, uint32_t) { (*c)++; }, &c_ip));
    }
    Simulator::Stop(Seconds(T_START + g_sim));
    Simulator::Run();

    uint32_t mem = 0, stuck = 0;
    for (auto &d : D) { if (d.st == Dev::MEMBER) mem++; else if (d.st != Dev::OFF) stuck++; }
    std::ofstream sm(g_out + "_summary.csv");
    sm << "link,scheme,n,loss,churn,run,la_busy_frac,phy_frames,phy_bytes,members_end,not_member_end";
    for (auto &kv : g_bytes) sm << ",bytes_" << kv.first << ",count_" << kv.first;
    sm << "\n" << g_link << "," << g_scheme << "," << g_n << "," << g_loss << "," << g_churn << "," << run << ","
       << LA.busy / g_sim << "," << g_phyFrames << "," << g_phyBytes << "," << mem << "," << stuck;
    for (auto &kv : g_bytes) sm << "," << kv.second << "," << g_count[kv.first];
    sm << "\n";
    if (getenv("FAGA_DEBUG")) std::cerr << "LA phyRxEnd=" << c_phyrx << " phyRxDrop=" << c_drop << " macRx=" << c_macrx << " ipRx=" << c_ip << "\n";
    Simulator::Destroy();
    return 0;
}
