using System;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ContentGuard
{
    static class Ui
    {
        public static readonly Font Body = new Font("Segoe UI", 10f);
        public static readonly Font Title = new Font("Segoe UI Semibold", 16f);

        public static void Style(Form f, int width, int height)
        {
            f.AutoScaleDimensions = new SizeF(96, 96);
            f.AutoScaleMode = AutoScaleMode.Dpi;
            f.Font = Body;
            f.BackColor = Color.White;
            f.ClientSize = new Size(width, height);
            f.StartPosition = FormStartPosition.CenterScreen;
            f.FormBorderStyle = FormBorderStyle.FixedDialog;
            f.MaximizeBox = false;
            f.Text = "Content Guard";
            f.Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        }

        public static Label Text(string text, int x, int y, int w, int h, Font font = null)
            => new Label { Text = text, Location = new Point(x, y), Size = new Size(w, h), Font = font ?? Body };

        public static Button Button(string text, int x, int y, int w, EventHandler click = null)
        {
            var b = new Button { Text = text, Location = new Point(x, y), Size = new Size(w, 32), UseVisualStyleBackColor = true };
            if (click != null) b.Click += click;
            return b;
        }

        public static TextBox Secret(int x, int y, int w, string name)
            => new TextBox { Location = new Point(x, y), Width = w, UseSystemPasswordChar = true, AccessibleName = name };

        public static void Warn(IWin32Window owner, string text)
            => MessageBox.Show(owner, text, "Content Guard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }

    sealed class PasswordPrompt : Form
    {
        readonly TextBox box = Ui.Secret(20, 48, 340, "Password");

        PasswordPrompt(string message)
        {
            Ui.Style(this, 380, 136);
            MinimizeBox = false;
            var ok = Ui.Button("OK", 170, 90, 90);
            var cancel = Ui.Button("Cancel", 270, 90, 90);
            ok.DialogResult = DialogResult.OK;
            cancel.DialogResult = DialogResult.Cancel;
            AcceptButton = ok;
            CancelButton = cancel;
            Controls.AddRange(new Control[] { Ui.Text(message, 20, 18, 345, 24), box, ok, cancel });
        }

        /// <summary>Returns null if cancelled.</summary>
        public static string Ask(IWin32Window owner, string message)
        {
            using (var f = new PasswordPrompt(message))
                return f.ShowDialog(owner) == DialogResult.OK ? f.box.Text : null;
        }
    }

    sealed class SetupForm : Form
    {
        readonly bool update = Config.Exists;
        readonly TextBox password = Ui.Secret(24, 214, 250, "Password"), again = Ui.Secret(290, 214, 250, "Password again");
        readonly CheckBox agree = new CheckBox { Location = new Point(24, 288), Size = new Size(520, 26),
            Text = "The person who uses this PC knows about this and agrees to it." };
        readonly Button install;

        public SetupForm()
        {
            Ui.Style(this, 564, 386);
            Text = "Content Guard Setup";
            install = Ui.Button(update ? "Update" : "Install", 330, 336, 100, OnInstall);
            install.Enabled = update;
            agree.CheckedChanged += (s, e) => install.Enabled = agree.Checked;
            AcceptButton = install;
            Controls.AddRange(new Control[]
            {
                Ui.Text("Block adult websites on this PC", 20, 18, 520, 36, Ui.Title),
                Ui.Text("Works in every normal browser and starts by itself with Windows.\n\n" +
                        "To check sites, website names are looked up through Cloudflare's free family filter. " +
                        "Content Guard itself keeps no record of what anyone visits.", 24, 62, 520, 96),
                Ui.Text(update ? "Enter the current password:" : "Choose a password (at least " + Password.MinLength + " characters):", 24, 186, 262, 24),
                password, install, Ui.Button("Cancel", 440, 336, 100, (s, e) => Close()),
            });
            if (!update)
                Controls.AddRange(new Control[]
                {
                    Ui.Text("Type it again:", 290, 186, 250, 24), again, agree,
                    Ui.Text("Needed to change anything or remove the app. A trusted person can choose and keep it.", 24, 246, 520, 26),
                });
        }

        async void OnInstall(object sender, EventArgs e)
        {
            if (!update && password.Text.Length < Password.MinLength)
            {
                Ui.Warn(this, "Use at least " + Password.MinLength + " characters.");
                return;
            }
            if (!update && password.Text != again.Text) { Ui.Warn(this, "The two passwords do not match."); return; }

            Enabled = false;
            install.Text = "Working...";
            try
            {
                var secret = password.Text;
                if (!await Task.Run(() => Installer.PasswordOk(secret)))
                {
                    Ui.Warn(this, "That password is not right.");
                    return;
                }
                await Task.Run(() => Installer.Install(secret));
                MessageBox.Show(this, "Content Guard is installed. Close and reopen any browser windows so it takes full effect.", "Content Guard");
                Hide();
                new MainForm().ShowDialog();
                Close();
            }
            catch (Exception ex) { Ui.Warn(this, "Setup did not finish.\n\n" + ex.Message); }
            finally
            {
                Enabled = true;
                install.Text = update ? "Update" : "Install";
            }
        }
    }

    /// <summary>What everyone sees: whether blocking is on, and nothing to change.</summary>
    sealed class MainForm : Form
    {
        readonly Panel banner = new Panel { Location = new Point(0, 0), Size = new Size(560, 124), BackColor = Color.DimGray };
        readonly Label headline = Ui.Text("Checking...", 22, 18, 516, 36, Ui.Title);
        readonly Label detail = Ui.Text("", 24, 60, 516, 60);
        readonly Timer timer = new Timer { Interval = 15000 };

        public MainForm()
        {
            Ui.Style(this, 560, 184);
            headline.ForeColor = detail.ForeColor = Color.White;
            banner.Controls.AddRange(new Control[] { headline, detail });
            Controls.AddRange(new Control[]
            {
                banner,
                Ui.Text("Only the person who holds the password can change this.", 24, 145, 390, 24),
                Ui.Button("Manage...", 436, 138, 100, Manage),
            });
            timer.Tick += (s, e) => Reload();
            Shown += (s, e) => { timer.Start(); Reload(); };
            FormClosed += (s, e) => timer.Dispose();
        }

        async void Manage(object sender, EventArgs e)
        {
            var password = PasswordPrompt.Ask(this, "Enter the password:");
            if (password == null) return;
            Enabled = false;
            var reply = await Task.Run(() => GuardClient.Send("lists", password));
            Enabled = true;
            if (!reply.Ok) { Ui.Warn(this, reply.Text); return; }
            using (var f = new ManageForm(password, reply.Text)) f.ShowDialog(this);
        }

        async void Reload()
        {
            var reply = await Task.Run(() => GuardClient.Send("status"));
            if (IsDisposed) return;
            switch (reply.Ok ? reply.Text : "stopped")
            {
                case "on":
                    Show(Color.FromArgb(22, 101, 52), "Adult websites are blocked", "Checked just now by testing the filter on this PC.");
                    break;
                case "offline":
                    Show(Color.DimGray, "No internet connection", "Protection is in place and will be checked again when you are back online.");
                    break;
                case "paused":
                    Show(Color.FromArgb(146, 64, 14), "Partly protected on this network",
                        "This network does not let the online filter through, so only the site list is blocked. It retries every 30 seconds.");
                    break;
                case "notworking":
                    Show(Color.FromArgb(153, 27, 27), "The filter is not working",
                        "Something on this PC, such as a VPN or company settings, is going around it. Only the site list is blocked.");
                    break;
                case "error":
                    Show(Color.FromArgb(153, 27, 27), "Protection could not be applied", "Restart the PC. If this stays, run the setup file again.");
                    break;
                default:
                    Show(Color.FromArgb(153, 27, 27), "Content Guard is not running", "Restart the PC. If this stays, run the setup file again.");
                    break;
            }
        }

        void Show(Color color, string head, string text)
        {
            banner.BackColor = color;
            headline.Text = head;
            detail.Text = text;
        }
    }

    /// <summary>For the password holder only. The service checks the password again on every change.</summary>
    sealed class ManageForm : Form
    {
        readonly ListBox blocked, allowed;
        string password;

        public ManageForm(string password, string lists)
        {
            this.password = password;
            Ui.Style(this, 640, 376);
            Text = "Content Guard - Manage";
            blocked = AddList("Also block", 24, "block", "unblock");
            allowed = AddList("Always allow", 332, "allow", "disallow");
            Controls.Add(Ui.Button("Change password", 24, 326, 150, ChangePassword));
            Controls.Add(Ui.Text("To remove: Windows Settings > Apps > Installed apps", 196, 331, 430, 24));
            Fill(lists);
        }

        ListBox AddList(string title, int x, string add, string remove)
        {
            var list = new ListBox { Location = new Point(x, 48), Size = new Size(284, 180), IntegralHeight = false, AccessibleName = title };
            var box = new TextBox { Location = new Point(x, 238), Width = 194, AccessibleName = title + ": website" };
            var addButton = Ui.Button("Add", x + 202, 235, 82, async (s, e) =>
            {
                if (box.Text.Trim() == "") { box.Focus(); return; }
                if (await Change(add, box.Text)) box.Clear();
            });
            box.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; addButton.PerformClick(); } };
            Controls.AddRange(new Control[]
            {
                Ui.Text(title, x, 20, 284, 24, new Font("Segoe UI Semibold", 10.5f)), list, box, addButton,
                Ui.Button("Remove selected", x, 274, 140, async (s, e) =>
                {
                    if (list.SelectedItem != null) await Change(remove, (string)list.SelectedItem);
                }),
            });
            return list;
        }

        async Task<bool> Change(string command, string arg)
        {
            Enabled = false;
            var reply = await Task.Run(() => GuardClient.Send(command, password, arg));
            var lists = await Task.Run(() => GuardClient.Send("lists", password));
            Enabled = true;
            if (lists.Ok) Fill(lists.Text);
            if (!reply.Ok) Ui.Warn(this, reply.Text);
            return reply.Ok;
        }

        async void ChangePassword(object sender, EventArgs e)
        {
            var next = PasswordPrompt.Ask(this, "New password (at least " + Password.MinLength + " characters):");
            if (next == null) return;
            var again = PasswordPrompt.Ask(this, "New password again:");
            if (again == null) return;
            if (next != again) { Ui.Warn(this, "The two new passwords do not match."); return; }
            Enabled = false;
            var reply = await Task.Run(() => GuardClient.Send("password", password, next));
            Enabled = true;
            if (!reply.Ok) { Ui.Warn(this, reply.Text); return; }
            password = next;
            MessageBox.Show(this, "Password changed.", "Content Guard");
        }

        void Fill(string lists)
        {
            var lines = lists.Split('\n');
            foreach (var (list, prefix) in new[] { (blocked, "block="), (allowed, "allow=") })
            {
                list.Items.Clear();
                list.Items.AddRange(lines.Where(l => l.StartsWith(prefix)).Select(l => l.Substring(prefix.Length)).ToArray());
            }
        }
    }
}
