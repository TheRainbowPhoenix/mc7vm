// OMSp client on Linux using Siemens' OMSp_managed_linux.dll + libwrapper_native.so (from ax-as-s7-hwld 4.0.0),
// the same session sequence hwld uses (AX.Simatic.OMS.Utils OnlineSessionBase.Connect): CreateSession, Init, SetLoginData,
// TLS verification callback + pinned end-entity certificate, Login. Then the TIA DB access path (OnlinePlusDbValuesHandler):
// GetBlobRemote(rid, [2550, 3|4|5]), GetVariableSubrangeRemote(rid, [2550, 6]), plus per-member [2550, lid, ...] reads / writes.
using System; using System.IO; using System.Linq; using System.Collections.Generic;
using Siemens.Automation.OMSPlus.Managed; using MObject = Siemens.Automation.OMSPlus.Managed.Object;

class Tls : ITLSVerificationCallback {
  public bool CallbackVerifyConnection(ClientSession s, bool certOk, uint chain, TLSCertificateInfo[] certs, bool addrOk, string remote, string certAddrs) {
    Console.WriteLine($"tls.verify certificates_ok={certOk} address_ok={addrOk} chain={chain} remote={remote}");
    return certOk && addrOk;                    // what hwld's TLSVerification accepts: pinned certificate and matching address
  }
  public bool IsSecurityWithoutTLSAllowed(ClientSession s) { Console.WriteLine("tls.plaintext_offered -> refused"); return false; }
}

static class P {
  static string E(Error e) => $"0x{(ulong)e.CompleteCode:x16}{(e.Succeeded ? "" : " FAILED")}";
  static uint U(string s) => s.StartsWith("0x") ? Convert.ToUInt32(s[2..], 16) : uint.Parse(s);
  static string Show(Value v) {
    var t = v.ValType; string s = t.ToString();
    { byte[] b = null; if (v.GetValue(ref b).Succeeded && b != null) return $"bytes[{b.Length}] {BitConverter.ToString(b).Replace("-", " ")}"; }
    { float f = 0; if (v.GetValue(ref f).Succeeded) return $"real {f}"; }
    { short i = 0; if (v.GetValue(ref i).Succeeded) return $"int {i}"; }
    { int i = 0; if (v.GetValue(ref i).Succeeded) return $"dint {i}"; }
    { byte i = 0; if (v.GetValue(ref i).Succeeded) return $"usint {i}"; }
    { ushort i = 0; if (v.GetValue(ref i).Succeeded) return $"uint {i}"; }
    { long i = 0; if (v.GetValue(ref i).Succeeded) return $"lint {i}"; }
    { bool x = false; if (v.GetValue(ref x).Succeeded) return $"bool {x}"; }
    { ulong x = 0; if (v.GetValue(ref x).Succeeded) return $"u64 {x}"; }
    { uint x = 0; if (v.GetValue(ref x).Succeeded) return $"u32 {x}"; }
    { string x = null; if (v.GetValue(ref x).Succeeded) return $"string '{x}'"; }
    return "type " + s;
  }
  static int Main(string[] a) {
    string host = a[0], certPath = a[1]; var cmds = a.Skip(2).ToArray();
    var root = new Root(); Console.WriteLine("root.start " + E(root.StartClient()));
    var sessions = root.ClientSessionContainer;
    var remote = new OMS_ACE_Addr(); var local = new OMS_ACE_Addr();
    Console.WriteLine("address " + E(remote.SetAddress($"::{host}:SIMATIC-ROOT-ES:6.0", 0x80, false)) + " " + E(local.SetAddress($"6::{host}:6.0:6.0:", 0x80, true)));
    ClientSession s = null;
    var policy = (ProxyUpdatePolicyOptions)int.Parse(Environment.GetEnvironmentVariable("OMSCLI_PROXY") ?? "1");   // 1 UpdateProxy (hwld default), 2 DoNotUpdateProxy
    var err = sessions.CreateSession(remote, local, policy, ref s); Console.WriteLine("session.create " + E(err)); if (err.Failed) return 2;
    Console.WriteLine("session.init " + E(s.Init()));
    Console.WriteLine("session.login_data " + E(s.SetLoginData(new LoginData { Role = 2, Application = "omscli", Host = "linux" })));
    s.TLSSetVerificationCallback(new Tls());
    var pin = new Blob(); pin.SetData(File.ReadAllBytes(certPath)); Console.WriteLine("tls.pin " + E(s.TLSSetEndEntityCertificate(pin)));
    err = s.Login(); Console.WriteLine("session.login " + E(err) + $" server_session_rid=0x{s.ServerSessionRID.RID:x8}"); if (err.Failed) return 3;
    int fails = 0;
    for (int i = 0; i < cmds.Length; i++) {
      var c = cmds[i].Split(' ', StringSplitOptions.RemoveEmptyEntries); int req = -1; Error r;
      try {
        switch (c[0]) {
          case "get": {
            Value v = null; var path = c.Skip(2).Select(U).ToArray();
            r = s.GetVariableSubrangeRemote(new Rid(U(c[1])), path, ref v, ref req);
            Console.WriteLine($"{cmds[i]} -> {E(r)} {(r.Succeeded && v != null ? Show(v) : "")}"); break; }
          case "blob": {
            Blob b = null; r = s.GetBlobRemote(U(c[1]), c.Skip(2).Select(U).ToArray(), ref b);
            byte[] d = null; if (r.Succeeded) b.GetData(ref d);
            Console.WriteLine($"{cmds[i]} -> {E(r)} {(d != null ? $"bytes[{d.Length}] {BitConverter.ToString(d).Replace("-", " ")}" : "")}"); break; }
          case "setreal": case "setint": case "setbool": case "setblob": {
            var path = c.Skip(2).Take(c.Length - 3).Select(U).ToArray(); string val = c[^1];
            Value v = c[0] switch { "setreal" => new Value(float.Parse(val)), "setint" => new Value(short.Parse(val)), "setbool" => new Value(val == "1" || val == "true"), _ => new Value() };
            if (c[0] == "setblob") v.SetValue(Convert.FromHexString(val));
            r = s.SetVariableSubrangeRemote(new Rid(U(c[1])), path, v, (byte)0, ref req);
            Console.WriteLine($"{cmds[i]} -> {E(r)}"); break; }
          case "explore": {
            IObject o = null; var er = c[1] == "session" ? s.ServerSessionRID : new Rid(U(c[1]));
            r = s.Explore(er, c.Length > 2 && c[2] == "deep", false, ref o, ref req);
            Console.WriteLine($"{cmds[i]} -> {E(r)}"); break; }
          case "subscribe": {   // subscribe MS RID AID path...   (cycle 100 ms, notify on change, print every value for MS milliseconds)
            int ms = int.Parse(c[1]); var path = c.Skip(3).Select(U).ToArray(); Subscription sub = null; int notes = 0;
            ClientSession.NoticeCBHandler h = (cb, so, changed) => {
              notes++; var it = sub.getAttributeReferenceIterator();
              for (; it.Current != null; it.Next()) { Value v = null; if (it.Current.getTargetValue(ref v).Succeeded && v != null) Console.WriteLine($"  notify #{notes} changed={changed} {Show(v)}"); }
            };
            r = s.CreateSubscription(ref sub, (SubscriptionRouteMode)(1 | 4), 0, h);
            Console.WriteLine($"subscription.create {E(r)}"); if (r.Failed) break;
            sub.SetCycleTime(100);
            uint hd = 0; r = sub.AddAttributeSubrangeReference(ref hd, new Rid(U(c[2])), path, new Rid(0), (byte)5);
            Console.WriteLine($"subscription.reference {E(r)} handle={hd}"); if (r.Failed) break;
            r = s.DownloadSubscription(sub, 0, ref req); Console.WriteLine($"subscription.download {E(r)}"); if (r.Failed) break;
            System.Threading.Thread.Sleep(ms); GC.KeepAlive(h);
            Console.WriteLine($"{cmds[i]} -> {E(r)} notifications={notes}"); break; }
          case "login": case "loginuser": {   // login PASSWORD (legacy / modern by server profile) | loginuser USER PASSWORD (UAC, hwld style)
            var pw = new System.Security.SecureString(); foreach (var ch in c[^1]) pw.AppendChar(ch);
            r = c[0] == "login" ? s.Legitimate(pw) : s.Legitimate(LegitimationMode.LegitimationModeLocalUser, c[1], pw);
            Console.WriteLine($"{c[0]} -> {E(r)}"); break; }
          case "access": {
            Value v = null; r = s.GetVariableRemote(s.ServerSessionRID, new Aid(1842), ref v, ref req);
            uint lvl = 0; if (r.Succeeded) v.GetValue(ref lvl); Console.WriteLine($"access -> {E(r)} level={lvl}"); break; }
          case "setu32": case "setu8": case "setdint": case "setu16": {    // typed writes: OperatingStateREQ (UDInt / DInt), USInt, UInt
            var path = c.Skip(2).Take(c.Length - 3).Select(U).ToArray(); string val = c[^1];
            Value v = c[0] switch { "setu32" => new Value(uint.Parse(val)), "setu8" => new Value(byte.Parse(val)), "setu16" => new Value(ushort.Parse(val)), _ => new Value(int.Parse(val)) };
            r = s.SetVariableSubrangeRemote(new Rid(U(c[1])), path, v, (byte)0, ref req);
            Console.WriteLine($"{cmds[i]} -> {E(r)}"); break; }
          case "alarmsub": {   // alarmsub MS SUBSYSTEM DOMAIN: subscription with an AlarmReference (2662) child linked (2660) to the alarm subsystem
            int ms = int.Parse(c[1]); Subscription sub = null; int notes = 0, objs = 0;
            ClientSession.NoticeCBHandler h = (cb, so, changed) => {
              notes++; var list = new MObject[32]; for (int k = 0; k < list.Length; k++) list[k] = new MObject(); ushort n = 0;
              var e = sub.UnlinkReceivedObjects(ref list, ref n);
              Console.WriteLine($"  notify #{notes} received_objects={n} {E(e)}");
              for (int k = 0; k < n; k++) {
                objs++; var o = list[k]; string line = $"    object rid=0x{o.RID.RID:x8}";
                foreach (var aid in new uint[] { 233, 2670, 2671, 7917 }) { Value v = new Value(); var ge = o.GetVariable(new Aid(aid), v); line += ge.Succeeded ? $" {aid}={Show(v)}" : $" {aid}:{E(ge)}"; }
                Console.WriteLine(line);
              }
            };
            r = s.CreateSubscription(ref sub, (SubscriptionRouteMode)(1 | 4), 0, h); Console.WriteLine($"subscription.create {E(r)}"); if (r.Failed) break;
            IObject child = null; r = sub.CreateChildObject(new Rid(2662), ref child); Console.WriteLine($"alarmreference.create(class 2662) {E(r)}");
            if (r.Succeeded) {
              Console.WriteLine("alarmreference.domain " + E(child.SetVariable(new Aid(2659), new Value(ushort.Parse(c[3])))));
              var t = new MObject(); t.SetRID(new Rid(U(c[2])));
              Console.WriteLine("alarmreference.link(2660) " + E(child.AddLink(t, new Aid(2660))));
            }
            r = s.DownloadSubscription(sub, 0, ref req); Console.WriteLine($"subscription.download {E(r)}"); if (r.Failed) break;
            System.Threading.Thread.Sleep(ms); GC.KeepAlive(h);
            Console.WriteLine($"{cmds[i]} -> {E(r)} notifications={notes} objects={objs}"); break; }
          case "sleep": System.Threading.Thread.Sleep(int.Parse(c[1])); continue;
          default: Console.WriteLine("unknown " + cmds[i]); continue;
        }
        if (r.Failed) fails++;
      } catch (Exception ex) { Console.WriteLine($"{cmds[i]} -> exception {ex.GetType().Name}: {ex.Message}"); fails++; }
    }
    Console.WriteLine("session.logout " + E(s.Logout())); sessions.DestroySession(ref s); root.StopClient();
    Console.WriteLine($"done fails={fails}"); return fails == 0 ? 0 : 1;
  }
}
