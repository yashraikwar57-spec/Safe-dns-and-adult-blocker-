# Safe-dns-and-adult-blocker-
[SafeDNS.cs](https://github.com/user-attachments/files/36855520/SafeDNS.cs)
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Reflection;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("SafeDNS")]
[assembly: AssemblyProduct("SafeDNS")]
[assembly: AssemblyVersion("4.0.0.0")]

static class Core
{
    const string Key = @"SOFTWARE\SafeDNS";
    const string TaskName = "SafeDNS Guard";

    public static readonly Dns[] BuiltIn = {
        new Dns("CleanBrowsing Adult", "Blocks adult sites (default)", "185.228.168.10,185.228.169.11", "2a0d:2a00:1::1,2a0d:2a00:2::1"),
        new Dns("CleanBrowsing Family", "Blocks adult, proxy and VPN sites", "185.228.168.168,185.228.169.168", "2a0d:2a00:1::,2a0d:2a00:2::"),
        new Dns("Cloudflare Family", "Blocks adult sites and malware", "1.1.1.3,1.0.0.3", "2606:4700:4700::1113,2606:4700:4700::1003"),
        new Dns("AdGuard Family", "Blocks adult sites and ads", "94.140.14.15,94.140.15.16", "2a10:50c0::bad1:ff,2a10:50c0::bad2:ff"),
        new Dns("OpenDNS FamilyShield", "Blocks adult sites", "208.67.222.123,208.67.220.123", ""),
        new Dns("Cloudflare", "Fast - NO adult blocking", "1.1.1.1,1.0.0.1", "2606:4700:4700::1111,2606:4700:4700::1001"),
        new Dns("Google", "NO adult blocking", "8.8.8.8,8.8.4.4", "2001:4860:4860::8888,2001:4860:4860::8844")
    };

    public static List<Dns> AllDns()
    {
        var list = new List<Dns>(BuiltIn);
        using (var k = Hklm().OpenSubKey(Key + @"\Custom"))
            if (k != null)
                foreach (var name in k.GetValueNames())
                {
                    var p = ((k.GetValue(name) as string) ?? "").Split('|');
                    if (p.Length == 2) list.Add(new Dns(name, "Your DNS: " + p[0], p[0], p[1]) { Custom = true });
                }
        return list;
    }

    public static Dns Selected
    {
        get
        {
            var name = Get(Key, "Selected") as string;
            foreach (var d in AllDns()) if (d.Name == name) return d;
            return BuiltIn[0];
        }
    }

    static void CheckOff()
    {
        if (Enabled) throw new Exception("Turn protection OFF first (type the passage) to change DNS.");
    }

    public static void Select(Dns d) { CheckOff(); Set(Key, "Selected", d.Name, RegistryValueKind.String); }

    public static void AddDns(string name, string v4, string v6)
    {
        CheckOff();
        foreach (var d in AllDns())
            if (string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase))
                throw new Exception("A DNS with this name already exists.");
        Set(Key + @"\Custom", name, v4 + "|" + v6, RegistryValueKind.String);
    }

    public static void RemoveDns(Dns d)
    {
        CheckOff();
        using (var k = Hklm().OpenSubKey(Key + @"\Custom", true))
            if (k != null) k.DeleteValue(d.Name, false);
    }

    // True when the adapter already uses exactly these servers, in this order.
    static bool Same(string current, string[] wanted)
    {
        var have = current.Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries);
        if (have.Length != wanted.Length) return false;
        for (int i = 0; i < have.Length; i++)
        {
            IPAddress a, b;
            if (!IPAddress.TryParse(have[i], out a) || !IPAddress.TryParse(wanted[i], out b) || !a.Equals(b)) return false;
        }
        return true;
    }

    static RegistryKey Hklm()
    {
        return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
    }

    static object Get(string path, string name)
    {
        using (var k = Hklm().OpenSubKey(path)) return k == null ? null : k.GetValue(name);
    }

    static void Set(string path, string name, object value, RegistryValueKind kind)
    {
        using (var k = Hklm().CreateSubKey(path)) k.SetValue(name, value, kind);
    }

    public static bool Enabled
    {
        get { object v = Get(Key, "Enabled"); return v is int && (int)v == 1; }
    }

    // The same passage stays until it has been typed, then the next one comes.
    public static int PassageNumber
    {
        get { object v = Get(Key, "PassageNumber"); return v is int && (int)v >= 0 ? (int)v % Motivation.Text.Length : 0; }
        set { Set(Key, "PassageNumber", value % Motivation.Text.Length, RegistryValueKind.DWord); }
    }

    static string Sys(string exe)
    {
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), exe);
    }

    static int Run(string exe, string args)
    {
        var p = new ProcessStartInfo(Sys(exe), args);
        p.UseShellExecute = false;
        p.CreateNoWindow = true;
        using (var proc = Process.Start(p))
        {
            if (!proc.WaitForExit(30000)) return -1;
            return proc.ExitCode;
        }
    }

    static List<NetworkInterface> Adapters()
    {
        var list = new List<NetworkInterface>();
        foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (n.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                n.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
            list.Add(n);
        }
        return list;
    }

    static string TcpPath(bool v6, string id)
    {
        return @"SYSTEM\CurrentControlSet\Services\" + (v6 ? "Tcpip6" : "Tcpip") + @"\Parameters\Interfaces\" + id;
    }

    static string CurrentDns(bool v6, string id)
    {
        return (Get(TcpPath(v6, id), "NameServer") as string) ?? "";
    }

    static void SetDns(string adapter, string ip, string[] servers)
    {
        string name = "name=\"" + adapter + "\"";
        if (servers.Length == 0)
        {
            Run("netsh.exe", "interface " + ip + " set dnsservers " + name + " source=dhcp");
            return;
        }
        Run("netsh.exe", "interface " + ip + " set dnsservers " + name + " static " + servers[0] + " primary validate=no");
        for (int i = 1; i < servers.Length; i++)
            Run("netsh.exe", "interface " + ip + " add dnsservers " + name + " " + servers[i] + " index=" + (i + 1) + " validate=no");
    }

    // Returns the number of adapters now using the selected DNS.
    static int ApplyDns()
    {
        int ok = 0;
        var dns = Selected;
        var want4 = dns.V4.Split(',');
        // no IPv6 address: point at ::1 so the provider's unfiltered IPv6 DNS is not used
        var want6 = dns.V6.Length == 0 ? new[] { "::1" } : dns.V6.Split(',');
        foreach (var n in Adapters())
        {
            string id = n.Id;
            string v4 = CurrentDns(false, id), v6 = CurrentDns(true, id);
            string backup = Key + @"\Original\" + id;
            if (Get(backup, "V4") == null)
            {
                Set(backup, "V4", Same(v4, want4) ? "" : v4, RegistryValueKind.String);
                Set(backup, "V6", Same(v6, want6) ? "" : v6, RegistryValueKind.String);
            }
            if (!Same(v4, want4)) SetDns(n.Name, "ipv4", want4);
            if (n.Supports(NetworkInterfaceComponent.IPv6) && !Same(v6, want6)) SetDns(n.Name, "ipv6", want6);
            if (Same(CurrentDns(false, id), want4)) ok++;
        }
        return ok;
    }

    static void RestoreDns()
    {
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var n in Adapters()) names[n.Id] = n.Name;
        string[] ids;
        using (var k = Hklm().OpenSubKey(Key + @"\Original"))
            ids = k == null ? new string[0] : k.GetSubKeyNames();
        char[] sep = { ',', ' ' };
        foreach (var id in ids)
        {
            string v4 = (Get(Key + @"\Original\" + id, "V4") as string) ?? "";
            string v6 = (Get(Key + @"\Original\" + id, "V6") as string) ?? "";
            if (names.ContainsKey(id))
            {
                SetDns(names[id], "ipv4", v4.Split(sep, StringSplitOptions.RemoveEmptyEntries));
                SetDns(names[id], "ipv6", v6.Split(sep, StringSplitOptions.RemoveEmptyEntries));
            }
            else
            {
                // adapter is unplugged or disabled: restore its saved setting directly
                foreach (bool is6 in new[] { false, true })
                    using (var k = Hklm().OpenSubKey(TcpPath(is6, id), true))
                        if (k != null) k.SetValue("NameServer", is6 ? v6 : v4, RegistryValueKind.String);
            }
        }
        Hklm().DeleteSubKeyTree(Key + @"\Original", false);
    }

    // Browser "Secure DNS" would skip the Windows DNS setting, so it is switched off by policy.
    static readonly string[][] Policies = {
        new[] { @"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode", "off" },
        new[] { @"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode", "off" },
        new[] { @"SOFTWARE\Policies\BraveSoftware\Brave", "DnsOverHttpsMode", "off" },
        new[] { @"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Enabled", null },
        new[] { @"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Locked", null }
    };

    static void ApplyPolicies()
    {
        for (int i = 0; i < Policies.Length; i++)
        {
            var p = Policies[i];
            if (Get(Key + @"\Policy", "P" + i) == null)
            {
                object old = Get(p[0], p[1]);
                Set(Key + @"\Policy", "P" + i, old == null ? "-" : "=" + old, RegistryValueKind.String);
            }
            if (p[2] != null) Set(p[0], p[1], p[2], RegistryValueKind.String);
            else Set(p[0], p[1], p[1] == "Locked" ? 1 : 0, RegistryValueKind.DWord);
        }
    }

    static void RestorePolicies()
    {
        for (int i = 0; i < Policies.Length; i++)
        {
            var p = Policies[i];
            var saved = Get(Key + @"\Policy", "P" + i) as string;
            if (saved == null) continue;
            using (var k = Hklm().CreateSubKey(p[0]))
            {
                if (saved == "-") k.DeleteValue(p[1], false);
                else if (p[2] != null) k.SetValue(p[1], saved.Substring(1), RegistryValueKind.String);
                else k.SetValue(p[1], int.Parse(saved.Substring(1)), RegistryValueKind.DWord);
            }
        }
        Hklm().DeleteSubKeyTree(Key + @"\Policy", false);
    }

    static void InstallTask()
    {
        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SafeDNS");
        string target = Path.Combine(dir, "SafeDNS.exe");
        string self = Application.ExecutablePath;
        Directory.CreateDirectory(dir);
        if (!string.Equals(self, target, StringComparison.OrdinalIgnoreCase))
            File.Copy(self, target, true);

        string xml =
"<?xml version=\"1.0\" encoding=\"UTF-16\"?>" +
"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">" +
"<Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger>" +
"<TimeTrigger><Repetition><Interval>PT1M</Interval></Repetition><StartBoundary>2020-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>" +
"<Principals><Principal id=\"A\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>" +
"<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>" +
"<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>" +
"<StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT2M</ExecutionTimeLimit></Settings>" +
"<Actions Context=\"A\"><Exec><Command>" + SecurityElement.Escape(target) + "</Command><Arguments>/enforce</Arguments></Exec></Actions></Task>";

        string tmp = Path.Combine(dir, "task.xml");
        File.WriteAllText(tmp, xml, Encoding.Unicode);
        int code = Run("schtasks.exe", "/create /tn \"" + TaskName + "\" /xml \"" + tmp + "\" /f");
        File.Delete(tmp);
        if (code != 0) throw new Exception("Could not create the background guard task.");
    }

    // Stops the background task and the window from changing settings at the same time.
    static void Locked(Action action)
    {
        var sec = new MutexSecurity();
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            sec.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(sid, null), MutexRights.FullControl, AccessControlType.Allow));
        bool created;
        using (var m = new Mutex(false, @"Global\SafeDNS.Ops", out created, sec))
        {
            try { m.WaitOne(); } catch (AbandonedMutexException) { }
            try { action(); } finally { m.ReleaseMutex(); }
        }
    }

    public static void Enable()
    {
        Locked(() =>
        {
            InstallTask();
            ApplyPolicies();
            int ok = ApplyDns();
            Set(Key, "Enabled", 1, RegistryValueKind.DWord);
            Run("ipconfig.exe", "/flushdns");
            if (ok == 0) throw new Exception("No network adapter accepted the DNS setting. Connect to the internet and click Repair.");
        });
    }

    public static void Enforce()
    {
        Locked(() => { if (Enabled) { ApplyPolicies(); ApplyDns(); } });
    }

    public static void Disable()
    {
        Locked(() =>
        {
            Set(Key, "Enabled", 0, RegistryValueKind.DWord);
            Run("schtasks.exe", "/delete /tn \"" + TaskName + "\" /f");
            RestoreDns();
            RestorePolicies();
            Run("ipconfig.exe", "/flushdns");
        });
    }
}

static class Motivation
{
    public static readonly string[] Title = {
        "Understand the Trigger, Not Just the Habit",
        "Learn to Surf the Urge",
        "Replace the Habit, Don't Just Remove It",
        "Break the Shame Cycle",
        "Focus Only on Today"
    };
    public static readonly string[] Text = {
        "Pornography is rarely the actual root of the problem; most of the time, it is simply a fast-acting coping mechanism for an uncomfortable emotion. It usually steps in when you are dealing with boredom, high stress, loneliness, rejection, or plain physical exhaustion. Because your brain has learned that a screen provides instant relief from those feelings, it automatically reaches for it whenever discomfort shows up. The next time an urge hits, pause for a full minute before reacting and ask yourself what is actually going on beneath the surface. Once you name the real trigger - whether it is needing to vent about a bad day, getting some sleep, or just needing human connection - you can address it directly. Solving the real problem slowly starves the habit of its purpose.",
        "When a strong craving hits, it can feel like an emergency that will never go away until you give in. In reality, urges behave much more like ocean waves: they build up, reach an intense peak, and inevitably crash and fade away. You do not need to summon superhuman willpower to fight a craving for hours on end; you only need to outlast the peak, which typically drops off after 15 to 20 minutes. The most effective way to ride out that window is to immediately disrupt your physical environment. Stand up, leave the room, put your phone in another space, or step outside for fresh air. By refusing to negotiate with the urge and simply letting time pass, you teach your brain that you are the one in control.",
        "Trying to quit a deeply ingrained habit by simply sitting still and telling yourself \"don't do it\" almost always backfires. Pornography floods your brain with a cheap, effortless hit of dopamine, and if you leave a massive void where that stimulation used to be, your mind will constantly pull you back toward it. Real recovery requires building a life and a routine that offer healthier, more fulfilling rewards. Before temptation ever strikes, make a short, realistic list of go-to replacements you can turn to on autopilot - like doing a quick workout, taking a cold shower, cooking a meal, or diving into a hobby that keeps your hands and focus busy. Over time, your brain will start craving those real-world rewards instead of a screen.",
        "For almost everyone trying to quit, slip-ups happen along the way, and how you respond to them matters far more than the slip itself. The biggest trap in recovery is the shame cycle: you relapse, you feel disgusted and hopeless, and because you feel terrible, your brain immediately craves the one thing it knows will numb that pain - sending you right back to the screen. To break that loop, you have to stop treating a setback as a permanent moral failure and start treating it like useful data. Ask yourself calmly what led up to it, what time of day it happened, and what boundary was missing. Make one practical adjustment - like keeping your phone out of the bedroom or setting up a content blocker - forgive yourself, and get right back on track the same day.",
        "Standing at the beginning of recovery and promising yourself that you will \"never look at it again for the rest of your life\" can feel crushing. That kind of all-or-nothing pressure creates anxiety, and anxiety is one of the fastest triggers for a relapse. Instead of trying to conquer the next ten years, shrink your focus down to just the next 24 hours. You do not have to be perfect forever today; you only have to make clear, intentional choices until your head hits the pillow tonight. When you wake up tomorrow, you make that same small commitment all over again. Lasting freedom isn't built in one dramatic moment of willpower - it is built quietly by stringing together small, honest days."
    };
}

class Dns
{
    public string Name, Note, V4, V6;
    public bool Custom;
    public Dns(string name, string note, string v4, string v6) { Name = name; Note = note; V4 = v4; V6 = v6; }
}

static class Theme
{
    public static readonly Color Back = Color.FromArgb(9, 12, 24), Card = Color.FromArgb(20, 26, 46),
        Line = Color.FromArgb(45, 58, 96), Ink = Color.FromArgb(232, 240, 255), Dim = Color.FromArgb(130, 146, 180),
        Cyan = Color.FromArgb(0, 224, 255), Violet = Color.FromArgb(139, 92, 246),
        Green = Color.FromArgb(34, 230, 150), Red = Color.FromArgb(255, 77, 109);

    [DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    public static void Apply(Form f, int w, int h)
    {
        f.Font = new Font("Segoe UI", 10.5f);
        f.BackColor = Back;
        f.ForeColor = Ink;
        f.AutoScaleDimensions = new SizeF(96f, 96f);
        f.AutoScaleMode = AutoScaleMode.Dpi;
        f.ClientSize = new Size(w, h);
        f.FormBorderStyle = FormBorderStyle.FixedSingle;
        f.MaximizeBox = false;
        f.StartPosition = FormStartPosition.CenterParent;
        // dark title bar (ignored on older Windows)
        f.HandleCreated += (s, e) => { try { int on = 1; DwmSetWindowAttribute(f.Handle, 20, ref on, 4); } catch { } };
    }

    public static GraphicsPath Round(RectangleF r, float radius)
    {
        var p = new GraphicsPath();
        float d = radius * 2;
        p.AddArc(r.X, r.Y, d, d, 180, 90);
        p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        p.CloseFigure();
        return p;
    }

    public static Label Title(string text, Rectangle r, float size, Color color)
    {
        return new Label { Text = text, Bounds = r, ForeColor = color, BackColor = Color.Transparent,
            Font = new Font("Segoe UI", size, FontStyle.Bold), UseMnemonic = false };
    }

    public static TextBox Input(Rectangle r)
    {
        return new TextBox { Bounds = r, BackColor = Card, ForeColor = Ink, BorderStyle = BorderStyle.FixedSingle };
    }
}

class GlowButton : Button
{
    public bool Primary;
    bool hover;

    public GlowButton(string text, Rectangle r, bool primary = false)
    {
        Text = text; Bounds = r; Primary = primary;
        Cursor = Cursors.Hand;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
    }

    protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(Parent == null ? Theme.Back : Parent.BackColor);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var r = new RectangleF(1, 1, Width - 3, Height - 3);
        using (var path = Theme.Round(r, r.Height / 3f))
        {
            if (Primary && Enabled)
                using (var b = new LinearGradientBrush(new Rectangle(0, 0, Width, Height), Theme.Cyan, Theme.Violet, 0f))
                    g.FillPath(b, path);
            else
                using (var b = new SolidBrush(hover && Enabled ? Theme.Line : Theme.Card))
                    g.FillPath(b, path);
            using (var pen = new Pen(hover || Focused ? Theme.Cyan : Theme.Line, 1.5f))
                g.DrawPath(pen, path);
        }
        var color = !Enabled ? Theme.Dim : Primary ? Theme.Back : Theme.Ink;
        TextRenderer.DrawText(g, Text, Font, new Rectangle(0, 0, Width, Height), color,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
    }
}

// The large glowing ring that shows ON / OFF.
class Ring : Control
{
    public bool On;
    float angle;
    readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 40 };

    public Ring()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
        timer.Tick += (s, e) => { angle = (angle + (On ? 2.5f : 0.8f)) % 360; Invalidate(); };
        timer.Start();
    }

    protected override void Dispose(bool disposing) { if (disposing) timer.Dispose(); base.Dispose(disposing); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(Theme.Back);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var c = On ? Theme.Green : Theme.Red;
        float s = Math.Min(Width, Height);
        float x = (Width - s) / 2f, y = (Height - s) / 2f;
        var r = new RectangleF(x + s * 0.1f, y + s * 0.1f, s * 0.8f, s * 0.8f);
        for (int i = 7; i >= 1; i--)
            using (var pen = new Pen(Color.FromArgb(12, c), s * 0.015f * i))
                g.DrawEllipse(pen, r);
        using (var pen = new Pen(Theme.Line, s * 0.025f)) g.DrawEllipse(pen, r);
        using (var pen = new Pen(c, s * 0.025f))
        {
            g.DrawArc(pen, r, angle, 100);
            g.DrawArc(pen, r, angle + 180, 100);
        }
        using (var font = new Font("Segoe UI", s * 0.17f, FontStyle.Bold, GraphicsUnit.Pixel))
            TextRenderer.DrawText(g, On ? "ON" : "OFF", font, new Rectangle(0, 0, Width, Height), c,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
    }
}

class PassageForm : Form
{
    readonly TextBox input;
    readonly Label progress;
    readonly GlowButton ok;
    readonly string target;
    string last = "";

    public PassageForm(string passage, string title)
    {
        target = passage;
        Text = title;
        Theme.Apply(this, 640, 560);
        MinimizeBox = false;

        var panel = new Panel { Bounds = new Rectangle(16, 16, 608, 230), AutoScroll = true, BackColor = Theme.Card };
        // A Label cannot be selected or copied.
        var text = new Label { Text = passage, Bounds = new Rectangle(10, 10, 570, 220), UseMnemonic = false };
        panel.Controls.Add(text);
        Load += (s, e) =>
        {
            var need = TextRenderer.MeasureText(passage, text.Font, new Size(text.Width, int.MaxValue), TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
            text.Height = need.Height + text.Font.Height * 2;
        };

        input = Theme.Input(new Rectangle(16, 258, 608, 200));
        input.Multiline = true;
        input.ScrollBars = ScrollBars.Vertical;
        input.ShortcutsEnabled = false;   // blocks Ctrl+V, Shift+Insert and right-click paste
        input.AllowDrop = false;
        input.MaxLength = passage.Length + 50;
        input.TextChanged += OnTyped;

        progress = new Label { Text = "0 / " + passage.Length + " characters correct", Bounds = new Rectangle(16, 470, 608, 24), ForeColor = Theme.Cyan };
        ok = new GlowButton("Turn OFF", new Rectangle(344, 506, 135, 40)) { Enabled = false, DialogResult = DialogResult.OK };
        var cancel = new GlowButton("Keep it ON", new Rectangle(489, 506, 135, 40), true) { DialogResult = DialogResult.Cancel };
        CancelButton = cancel;
        Controls.AddRange(new Control[] { panel, input, progress, ok, cancel });
        ActiveControl = input;
    }

    void OnTyped(object sender, EventArgs e)
    {
        // typing adds one character at a time (Enter adds two); anything bigger is a paste
        if (input.Text.Length - last.Length > 2)
        {
            input.Text = last;
            input.SelectionStart = last.Length;
            return;
        }
        last = input.Text;
        string typed = last.Replace("\r", "").Replace("\n", " ");
        int i = 0;
        while (i < typed.Length && i < target.Length && typed[i] == target[i]) i++;
        bool mistake = i < typed.Length && typed.TrimEnd().Length > i;
        progress.Text = i + " / " + target.Length + " characters correct" + (mistake ? "  -  there is a mistake, fix it" : "");
        progress.ForeColor = mistake ? Theme.Red : Theme.Cyan;
        ok.Enabled = typed.TrimEnd() == target;
    }
}

class AddDnsForm : Form
{
    readonly TextBox name, a, b, c, d;
    public string DnsName, V4, V6;

    public AddDnsForm()
    {
        Text = "Add DNS";
        Theme.Apply(this, 420, 390);
        MinimizeBox = false;
        name = Row("Name", 16);
        a = Row("Primary IPv4 (required)", 78);
        b = Row("Secondary IPv4", 140);
        c = Row("Primary IPv6", 202);
        d = Row("Secondary IPv6", 264);
        name.MaxLength = 40;
        var save = new GlowButton("Add", new Rectangle(164, 334, 115, 40), true);
        var cancel = new GlowButton("Cancel", new Rectangle(289, 334, 115, 40)) { DialogResult = DialogResult.Cancel };
        save.Click += OnSave;
        AcceptButton = save;
        CancelButton = cancel;
        Controls.AddRange(new Control[] { save, cancel });
    }

    TextBox Row(string label, int y)
    {
        Controls.Add(new Label { Text = label, Bounds = new Rectangle(16, y, 388, 22), ForeColor = Theme.Dim });
        var t = Theme.Input(new Rectangle(16, y + 24, 388, 28));
        Controls.Add(t);
        return t;
    }

    static string Join(AddressFamily family, params TextBox[] boxes)
    {
        var list = new List<string>();
        foreach (var box in boxes)
        {
            string s = box.Text.Trim();
            if (s.Length == 0) continue;
            IPAddress ip;
            if (!IPAddress.TryParse(s, out ip) || ip.AddressFamily != family || s.Contains("%") ||
                (family == AddressFamily.InterNetwork && s.Split('.').Length != 4))
                throw new Exception("This is not a valid " + (family == AddressFamily.InterNetwork ? "IPv4" : "IPv6") + " address: " + s);
            list.Add(ip.ToString());
        }
        return string.Join(",", list.ToArray());
    }

    void OnSave(object sender, EventArgs e)
    {
        try
        {
            DnsName = name.Text.Trim();
            if (DnsName.Length == 0) throw new Exception("Please enter a name.");
            V4 = Join(AddressFamily.InterNetwork, a, b);
            V6 = Join(AddressFamily.InterNetworkV6, c, d);
            if (a.Text.Trim().Length == 0) throw new Exception("Please enter the primary IPv4 address.");
            DialogResult = DialogResult.OK;
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "SafeDNS"); }
    }
}

class MainForm : Form
{
    readonly Ring ring = new Ring();
    readonly Label status, using_, hint;
    readonly ListBox list = new ListBox();
    readonly GlowButton toggle, second, add, remove;
    bool loading, exiting, told;
    readonly NotifyIcon tray = new NotifyIcon();
    readonly Icon onIcon = MakeIcon(Theme.Green), offIcon = MakeIcon(Theme.Red);

    // Shield with a lock; green when protection is ON, red when OFF.
    static Icon MakeIcon(Color color)
    {
        using (var bmp = new Bitmap(32, 32))
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var shield = new GraphicsPath())
            {
                shield.AddBezier(16, 0, 21, 4, 27, 5, 30, 5);
                shield.AddBezier(30, 5, 30, 20, 26, 27, 16, 32);
                shield.AddBezier(16, 32, 6, 27, 2, 20, 2, 5);
                shield.AddBezier(2, 5, 5, 5, 11, 4, 16, 0);
                using (var b = new SolidBrush(color)) g.FillPath(b, shield);
            }
            using (var pen = new Pen(Theme.Back, 2.5f)) g.DrawArc(pen, 11, 8, 10, 11, 180, 180);
            using (var b = new SolidBrush(Theme.Back)) g.FillRectangle(b, 9, 14, 14, 10);
            return Icon.FromHandle(bmp.GetHicon());
        }
    }

    public void Restore()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    void HideToTray()
    {
        Hide();
        if (told) return;
        told = true;
        tray.ShowBalloonTip(3000, "SafeDNS", "Still here in the tray. Double-click the icon to open.", ToolTipIcon.Info);
    }

    void SetupTray()
    {
        MinimizeBox = true;
        var menu = new ContextMenuStrip();
        menu.Items.Add("Open SafeDNS", null, (s, e) => Restore());
        menu.Items.Add("Exit (protection stays as it is)", null, (s, e) => { exiting = true; Close(); });
        tray.ContextMenuStrip = menu;
        tray.Icon = offIcon;
        tray.Text = "SafeDNS";
        tray.Visible = true;
        tray.DoubleClick += (s, e) => Restore();
        Resize += (s, e) => { if (WindowState == FormWindowState.Minimized) HideToTray(); };
        FormClosing += (s, e) =>
        {
            // the X button also goes to the tray; Windows shutdown is never blocked
            if (!exiting && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; HideToTray(); }
        };
        FormClosed += (s, e) => { tray.Visible = false; tray.Dispose(); };
    }

    public MainForm()
    {
        Text = "SafeDNS";
        Theme.Apply(this, 860, 590);
        StartPosition = FormStartPosition.CenterScreen;

        var brand = Theme.Title("SAFEDNS", new Rectangle(28, 18, 320, 40), 20f, Theme.Cyan);
        var tag = new Label { Text = "Adult site shield for your PC", Bounds = new Rectangle(30, 60, 320, 22), ForeColor = Theme.Dim };
        ring.Bounds = new Rectangle(70, 96, 240, 240);
        status = Theme.Title("", new Rectangle(20, 346, 340, 30), 13f, Theme.Ink);
        status.TextAlign = ContentAlignment.MiddleCenter;
        using_ = new Label { Bounds = new Rectangle(20, 380, 340, 24), ForeColor = Theme.Dim, TextAlign = ContentAlignment.MiddleCenter, UseMnemonic = false };
        toggle = new GlowButton("", new Rectangle(50, 420, 280, 52), true);
        second = new GlowButton("", new Rectangle(50, 484, 280, 42));

        var head = Theme.Title("DNS SERVERS", new Rectangle(396, 24, 440, 28), 12f, Theme.Ink);
        hint = new Label { Bounds = new Rectangle(396, 56, 440, 24), ForeColor = Theme.Dim };
        list.Bounds = new Rectangle(396, 86, 440, 430);
        list.BackColor = Theme.Back;
        list.BorderStyle = BorderStyle.None;
        list.DrawMode = DrawMode.OwnerDrawFixed;
        list.IntegralHeight = false;
        list.DrawItem += DrawDns;
        list.SelectedIndexChanged += OnPick;
        add = new GlowButton("+  Add DNS", new Rectangle(396, 528, 214, 42));
        remove = new GlowButton("Delete", new Rectangle(622, 528, 214, 42));

        toggle.Click += OnToggle;
        second.Click += OnSecond;
        add.Click += OnAdd;
        remove.Click += OnRemove;
        Controls.AddRange(new Control[] { brand, tag, ring, status, using_, toggle, second, head, hint, list, add, remove });
        Load += (s, e) => { list.ItemHeight = Math.Min(255, list.Font.Height * 2 + 18); RefreshState(); };
        ActiveControl = toggle;
        SetupTray();
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
    }

    void DrawDns(object sender, DrawItemEventArgs e)
    {
        if (e.Index < 0) return;
        var d = (Dns)list.Items[e.Index];
        var g = e.Graphics;
        bool picked = d.Name == Core.Selected.Name;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using (var b = new SolidBrush(Theme.Back)) g.FillRectangle(b, e.Bounds);
        var r = new RectangleF(e.Bounds.X + 1, e.Bounds.Y + 3, e.Bounds.Width - 4, e.Bounds.Height - 7);
        using (var path = Theme.Round(r, 10))
        {
            using (var b = new SolidBrush(Theme.Card)) g.FillPath(b, path);
            using (var pen = new Pen(picked ? Theme.Cyan : Theme.Line, picked ? 2f : 1f)) g.DrawPath(pen, path);
        }
        int x = e.Bounds.X + 16, w = e.Bounds.Width - 100, h = list.Font.Height;
        var flags = TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;
        using (var bold = new Font(list.Font, FontStyle.Bold))
        {
            TextRenderer.DrawText(g, d.Name, bold, new Rectangle(x, e.Bounds.Y + 8, w, h + 2), Theme.Ink, flags);
            if (picked)
                TextRenderer.DrawText(g, "ACTIVE", bold, new Rectangle(e.Bounds.Right - 84, e.Bounds.Y, 70, e.Bounds.Height), Theme.Cyan,
                    TextFormatFlags.Right | TextFormatFlags.VerticalCenter);
        }
        TextRenderer.DrawText(g, d.Note, list.Font, new Rectangle(x, e.Bounds.Y + 10 + h, w, h + 2), Theme.Dim, flags);
    }

    void RefreshState()
    {
        loading = true;
        bool on = Core.Enabled;
        var current = Core.Selected;
        ring.On = on;
        tray.Icon = on ? onIcon : offIcon;
        tray.Text = on ? "SafeDNS - Protection ON" : "SafeDNS - Protection OFF";
        status.Text = on ? "Protection is ON" : "Protection is OFF";
        status.ForeColor = on ? Theme.Green : Theme.Red;
        using_.Text = current.Name;
        toggle.Text = on ? "Turn OFF (type passage)" : "Turn ON protection";
        second.Text = "Repair (apply again)";
        second.Visible = on;
        hint.Text = on ? "Locked while protection is ON" : "Click a DNS to use it";
        list.Items.Clear();
        foreach (var d in Core.AllDns())
        {
            list.Items.Add(d);
            if (d.Name == current.Name) list.SelectedIndex = list.Items.Count - 1;
        }
        list.Enabled = add.Enabled = !on;
        remove.Enabled = !on && current.Custom;
        loading = false;
        Invalidate(true);
    }

    void Work(Action a)
    {
        Cursor = Cursors.WaitCursor;
        Enabled = false;
        try { a(); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "SafeDNS", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        Enabled = true;
        Cursor = Cursors.Default;
        RefreshState();
    }

    void OnPick(object sender, EventArgs e)
    {
        if (loading || list.SelectedItem == null) return;
        var d = (Dns)list.SelectedItem;
        // refresh after the list has finished handling the click
        BeginInvoke((Action)(() => Work(() => Core.Select(d))));
    }

    void OnAdd(object sender, EventArgs e)
    {
        using (var f = new AddDnsForm())
            if (f.ShowDialog(this) == DialogResult.OK) Work(() => Core.AddDns(f.DnsName, f.V4, f.V6));
    }

    void OnRemove(object sender, EventArgs e)
    {
        var d = Core.Selected;
        if (d.Custom && MessageBox.Show(this, "Delete \"" + d.Name + "\"?", "SafeDNS", MessageBoxButtons.YesNo) == DialogResult.Yes)
            Work(() => Core.RemoveDns(d));
    }

    void OnToggle(object sender, EventArgs e)
    {
        if (!Core.Enabled)
        {
            var d = Core.Selected;
            var answer = MessageBox.Show(this,
                "DNS: " + d.Name + "\n" + d.Note +
                "\n\nAfter turning ON, you must type the whole passage to turn it OFF or change DNS.\n\nTurn on now?",
                "SafeDNS", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (answer == DialogResult.Yes) Work(Core.Enable);
        }
        else
        {
            int number = Core.PassageNumber;
            var title = "Passage " + (number + 1) + " of " + Motivation.Text.Length + ": " + Motivation.Title[number];
            using (var f = new PassageForm(Motivation.Text[number], title))
                if (f.ShowDialog(this) == DialogResult.OK) Work(() => { Core.Disable(); Core.PassageNumber = number + 1; });
        }
    }

    void OnSecond(object sender, EventArgs e)
    {
        if (Core.Enabled) Work(Core.Enable);
    }
}

static class Program
{
    [STAThread]
    static void Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "/enforce")
        {
            try { Core.Enforce(); } catch { Environment.ExitCode = 1; }
            return;
        }
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        // a second start only brings the window that is already in the tray back
        bool first;
        using (var show = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\SafeDNS.Show", out first))
        {
            if (!first) { show.Set(); return; }
            var main = new MainForm();
            var handle = main.Handle;
            var wait = ThreadPool.RegisterWaitForSingleObject(show, (state, timedOut) =>
            {
                try { main.BeginInvoke((Action)main.Restore); } catch (InvalidOperationException) { }
            }, null, -1, false);
            Application.Run(main);
            wait.Unregister(null);
        }
    }
}
