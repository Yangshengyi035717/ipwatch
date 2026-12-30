using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

// 只在 Windows 当前用户上下文保存设备私钥。浏览器接收一次性、短时有效的票据。
internal static class Launcher {
    static readonly string Home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IPWatch-US");
    static readonly string Device = Path.Combine(Home,"device.dpapi");
    static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
    const string WebUrl = "https://ip.example.com/";
    static void Browser() { Process.Start(new ProcessStartInfo(WebUrl){UseShellExecute=true}); }
    const string Url = "http://127.0.0.1:18763/";
    const string Tunnel = "-N -T -o ExitOnForwardFailure=yes -o ServerAliveInterval=45 -o ServerAliveCountMax=3 -L 127.0.0.1:18763:127.0.0.1:18763 admin@203.0.113.10";

    static RSACryptoServiceProvider Identity(bool enroll) {
        var key = new RSACryptoServiceProvider(2048, new CspParameters(24) { Flags=CspProviderFlags.CreateEphemeralKey });
        key.PersistKeyInCsp=false;
        if (File.Exists(Device)) {
            key.ImportCspBlob(ProtectedData.Unprotect(File.ReadAllBytes(Device),null,DataProtectionScope.CurrentUser));
        } else {
            if (!enroll) throw new InvalidOperationException("当前 Windows 用户尚未与服务器配对，请使用原电脑和原账号。");
            Directory.CreateDirectory(Home);
            byte[] blob=ProtectedData.Protect(key.ExportCspBlob(true),null,DataProtectionScope.CurrentUser);
            using(var f=new FileStream(Device,FileMode.CreateNew,FileAccess.Write)) f.Write(blob,0,blob.Length);
        }
        return key;
    }
    static Dictionary<string,object> Call(string action, object data, string session="") {
        var web = (HttpWebRequest)WebRequest.Create(Url+"api/"+action);
        web.Method="POST";web.AllowAutoRedirect=false;web.Proxy=null;
        web.Timeout=action=="challenge"?4500:26000;web.ReadWriteTimeout=26000;
        web.KeepAlive=false;web.ContentType="application/json";web.Headers["X-IPWatch"]="1";
        if (session.Length>0) web.Headers["Authorization"]="Bearer "+session;
        byte[] bytes=Encoding.UTF8.GetBytes(Json.Serialize(data));web.ContentLength=bytes.Length;
        using(var s=web.GetRequestStream()) s.Write(bytes,0,bytes.Length);
        using(var res=(HttpWebResponse)web.GetResponse()) {
            if (res.StatusCode!=HttpStatusCode.OK || res.ContentLength<1 || res.ContentLength>500000) throw new InvalidDataException();
            using(var reader=new StreamReader(res.GetResponseStream(),Encoding.UTF8))
                return Json.Deserialize<Dictionary<string,object>>(reader.ReadToEnd());
        }
    }
    static string Challenge(bool check) {
        try {return (string)Call("challenge",new {})["nonce"];}
        catch(WebException e) {
            if(check || e.Status!=WebExceptionStatus.ConnectFailure)throw;
            string msg="本机隧道未连接。是否用 Windows OpenSSH 建立临时隧道？\n\n选择“否”将使用网页登录。也可在 HexHub 手动开启本地转发：\n127.0.0.1:18763 → 127.0.0.1:18763\n然后重新双击入口。";
            if(MessageBox.Show(msg,"哨点 · 连接",MessageBoxButtons.YesNo,MessageBoxIcon.Information)!=DialogResult.Yes)throw new OperationCanceledException();
            var bin=Path.Combine(Environment.SystemDirectory,"OpenSSH","ssh.exe");
            using(var p=Process.Start(new ProcessStartInfo(bin,Tunnel){UseShellExecute=true})) {
                for(int i=0;i<120&&!p.HasExited;i++) {
                    Thread.Sleep(1000);
                    try {return (string)Call("challenge",new {})["nonce"];}
                    catch(WebException){ }
                }
            }
            throw new InvalidOperationException("SSH 隧道未建立，请用 HexHub 转发 18763 端口。");
        }
    }
    [STAThread] static int Main(string[] args) {
        bool enroll=args.Length==1&&args[0]=="--enroll";
        bool check=args.Length==1&&args[0]=="--check";
        try {
            if(!enroll&&!check&&(!File.Exists(Device)||Array.IndexOf(args,"--web")>=0)) {
                Browser();return 0;
            }
            using(var key=Identity(enroll)) {
                if(enroll) {
                    File.WriteAllText(Path.Combine(Home,"device.pub"),Convert.ToBase64String(key.ExportParameters(false).Modulus),Encoding.ASCII);
                    return 0;
                }
                string nonce=Challenge(check);
                if(!System.Text.RegularExpressions.Regex.IsMatch(nonce,"^[0-9a-f]{64}$"))throw new InvalidDataException();
                byte[] sign=key.SignData(Encoding.ASCII.GetBytes("IPWatch:us:v1:"+nonce),CryptoConfig.MapNameToOID("SHA256"));
                string ticket=(string)Call("ticket",new { nonce=nonce, signature=Convert.ToBase64String(sign) })["ticket"];
                if(!System.Text.RegularExpressions.Regex.IsMatch(ticket,"^[a-zA-Z0-9_-]{43}$"))throw new InvalidDataException();
                if(check) {
                    string session=(string)Call("login",new { ticket=ticket })["session"];
                    try {
                        var state=Call("state",new {view="blocks"},session);
                        if(!state.ContainsKey("metrics")||!state.ContainsKey("rows"))return 5;
                        var detail=Call("detail",new {ip="192.0.2.1",window="7d"},session);
                        if(!detail.ContainsKey("recent"))return 6;
                        try {Call("login",new {ticket=ticket});return 7;}
                        catch(WebException e) {var r=e.Response as HttpWebResponse; if(r==null||r.StatusCode!=HttpStatusCode.Unauthorized)return 8; r.Close();}
                    } finally {Call("logout",new {},session);}
                } else Process.Start(new ProcessStartInfo(Url+"#ticket="+ticket){UseShellExecute=true});
            }
            return 0;
        } catch(OperationCanceledException) {if(!check&&!enroll) Browser();return 1;}
        catch(Exception e) {
            if(!check&&!enroll && MessageBox.Show("桌面身份无法验证或隧道未连接。是否使用安全网页登录？","哨点 · IP 管理器",MessageBoxButtons.YesNo,MessageBoxIcon.Information)==DialogResult.Yes) Browser();
            return e is WebException?3:4;
        }
    }
}
