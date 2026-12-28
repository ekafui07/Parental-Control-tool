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
                    Ui.Text("It is needed to allow a site or remove the app. Someone trusted can choose it and keep it.", 24, 246, 520, 26),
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

    sealed class MainForm : Form
    {
        readonly Panel banner = new Panel { Location = new Point(0, 0), Size = new Size(640, 104), BackColor = Color.DimGray };
        readonly Label headline = Ui.Text("Checking...", 22, 16, 596, 36, Ui.Title);
        readonly Label detail = Ui.Text("", 24, 56, 596, 44);
        readonly ListBox blocked, allowed;
        readonly Timer timer = new Timer { Interval = 15000 };

        public MainForm()
        {
            Ui.Style(this, 640, 470);
            headline.ForeColor = detail.ForeColor = Color.White;
            banner.Controls.AddRange(new Control[] { headline, detail });
            Controls.Add(banner);
            blocked = AddList("Also block", 24, "block", "unblock", false);
            allowed = AddList("Always allow", 332, "allow", "disallow", true);
            Controls.Add(Ui.Button("Change password", 24, 422, 150, ChangePassword));
            Controls.Add(Ui.Text("To remove: Windows Settings > Apps > Installed apps", 196, 427, 430, 24));
            timer.Tick += (s, e) => Reload();
            Shown += (s, e) => { timer.Start(); Reload(); };
            FormClosed += (s, e) => timer.Dispose();
        }

        ListBox AddList(string title, int x, string add, string remove, bool addNeedsPassword)
        {
            var list = new ListBox { Location = new Point(x, 148), Size = new Size(284, 180), IntegralHeight = false, AccessibleName = title };
            var box = new TextBox { Location = new Point(x, 338), Width = 194, AccessibleName = title + ": website" };
            var addButton = Ui.Button("Add", x + 202, 335, 82, async (s, e) =>
            {
                if (box.Text.Trim() == "") { box.Focus(); return; }
                if (await Change(add, box.Text, addNeedsPassword)) box.Clear();
            });
            box.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; addButton.PerformClick(); } };
            Controls.AddRange(new Control[]
            {
                Ui.Text(title, x, 120, 284, 24, new Font("Segoe UI Semibold", 10.5f)), list, box, addButton,
                Ui.Button("Remove selected", x, 374, 140, async (s, e) =>
                {
                    if (list.SelectedItem != null) await Change(remove, (string)list.SelectedItem, true);
                }),
            });
            return list;
        }

        async Task<bool> Change(string command, string arg, bool needsPassword)
        {
            var password = "";
            if (needsPassword && (password = PasswordPrompt.Ask(this, "Enter the password:")) == null) return false;
            Enabled = false;
            var reply = await Task.Run(() => GuardClient.Send(command, password, arg));
            Enabled = true;
            if (!reply.Ok) Ui.Warn(this, reply.Text);
            Reload();
            return reply.Ok;
        }

        async void ChangePassword(object sender, EventArgs e)
        {
            var current = PasswordPrompt.Ask(this, "Current password:");
            if (current == null) return;
            var next = PasswordPrompt.Ask(this, "New password (at least " + Password.MinLength + " characters):");
            if (next == null) return;
            var again = PasswordPrompt.Ask(this, "New password again:");
            if (again == null) return;
            if (next != again) { Ui.Warn(this, "The two new passwords do not match."); return; }
            Enabled = false;
            var reply = await Task.Run(() => GuardClient.Send("password", current, next));
            Enabled = true;
            if (reply.Ok) MessageBox.Show(this, "Password changed.", "Content Guard");
            else Ui.Warn(this, reply.Text);
        }

        async void Reload()
        {
            var reply = await Task.Run(() => GuardClient.Send("status"));
            if (IsDisposed) return;
            var lines = reply.Ok ? reply.Text.Split('\n') : new[] { "state=stopped" };
            switch (lines[0].Substring(6))
            {
                case "on":
                    Show(Color.FromArgb(22, 101, 52), "Adult websites are blocked", "Checked just now by testing the filter on this PC.");
                    break;
                case "offline":
                    Show(Color.DimGray, "No internet connection", "Protection is in place and will be checked again when you are back online.");
                    break;
                case "paused":
                    Show(Color.FromArgb(146, 64, 14), "Partly protected on this network",
                        "This network does not let the online filter through. Only the built-in list and your own list are blocked. It retries every 30 seconds.");
                    break;
                case "notworking":
                    Show(Color.FromArgb(153, 27, 27), "The filter is not working",
                        "Something on this PC, such as a VPN or company settings, is going around it. Only the built-in list and your own list are blocked.");
                    break;
                case "error":
                    Show(Color.FromArgb(153, 27, 27), "Protection could not be applied", "Restart the PC. If this stays, run the setup file again.");
                    break;
                default:
                    Show(Color.FromArgb(153, 27, 27), "Content Guard is not running", "Restart the PC. If this stays, run the setup file again.");
                    return;
            }
            Fill(blocked, lines, "block=");
            Fill(allowed, lines, "allow=");
        }

        void Show(Color color, string head, string text)
        {
            banner.BackColor = color;
            headline.Text = head;
            detail.Text = text;
        }

        static void Fill(ListBox list, string[] lines, string prefix)
        {
            var items = lines.Where(l => l.StartsWith(prefix)).Select(l => l.Substring(prefix.Length)).ToArray();
            if (items.SequenceEqual(list.Items.Cast<string>())) return;
            list.Items.Clear();
            list.Items.AddRange(items);
        }
    }
}
