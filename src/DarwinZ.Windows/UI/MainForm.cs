using System.Diagnostics;
using DarwinZ.Core.Contracts;
using DarwinZ.Core.Coordination;
using DarwinZ.Core.Reporting;

namespace DarwinZ.Windows.UI;

public sealed class MainForm : Form
{
    private readonly Coordinator _coordinator;
    private readonly ICredentialStore _credentialStore;
    private readonly IReportComposer _reportComposer;
    private readonly IReferenceVerifier _verifier;

    private readonly Button _addFilesButton = new() { Text = "&Add files", AutoSize = true };
    private readonly Button _clearListButton = new() { Text = "C&lear list", AutoSize = true };
    private readonly Button _settingsButton = new() { Text = "&Settings", AutoSize = true };
    private readonly Button _aboutButton = new() { Text = "A&bout", AutoSize = true };
    private readonly Label _statusBanner = new() { AutoSize = true, Text = "Drag and drop files anywhere in this window, or click Add files.", Font = new Font(SystemFonts.DefaultFont.FontFamily, 10.5f, FontStyle.Bold), Padding = new Padding(6, 4, 0, 0) };

    private readonly Panel _settingsPanel = new() { Visible = false, Dock = DockStyle.Top, Height = 88, Padding = new Padding(8), BorderStyle = BorderStyle.FixedSingle };
    private readonly TextBox _apiKeyBox = new() { UseSystemPasswordChar = true, Width = 280, AccessibleName = "VirusTotal API Key" };
    private readonly CheckBox _rememberCheck = new() { Text = "Remember on this PC (DPAPI)", AutoSize = true };
    private readonly Button _saveKeyButton = new() { Text = "Save", AutoSize = true };
    private readonly Button _forgetKeyButton = new() { Text = "Forget", AutoSize = true };
    private readonly Button _cancelKeyButton = new() { Text = "Cancel", AutoSize = true };
    private readonly Label _keyStatusLabel = new() { AutoSize = true };

    private readonly SplitContainer _split = new() { Dock = DockStyle.Fill, FixedPanel = FixedPanel.Panel1 };
    private readonly ListView _queueList = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false };
    private readonly Button _removeButton = new() { Text = "&Remove", AutoSize = true };
    private readonly Button _cancelButton = new() { Text = "&Cancel", AutoSize = true };

    private readonly Label _fileHeaderLabel = new() { AutoSize = true, Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold) };
    private readonly Label _fileMetaLabel = new() { AutoSize = true };
    private readonly TextBox _refInputBox = new() { Multiline = true, ScrollBars = ScrollBars.Vertical, Height = 64, Dock = DockStyle.Top, AccessibleName = "Reference hashes input" };
    private readonly Button _pasteRefButton = new() { Text = "&Paste", AutoSize = true };
    private readonly Button _applyRefButton = new() { Text = "A&pply", AutoSize = true };
    private readonly Button _clearRefButton = new() { Text = "Clear", AutoSize = true };
    private readonly Label _refErrorLabel = new() { AutoSize = true, ForeColor = Color.DarkRed };

    private readonly TextBox _md5Box = new() { ReadOnly = true, Width = 420, AccessibleName = "MD5 hash" };
    private readonly TextBox _sha1Box = new() { ReadOnly = true, Width = 420, AccessibleName = "SHA-1 hash" };
    private readonly TextBox _sha256Box = new() { ReadOnly = true, Width = 420, AccessibleName = "SHA-256 hash" };
    private readonly Label _md5StatusLabel = new() { AutoSize = true };
    private readonly Label _sha1StatusLabel = new() { AutoSize = true };
    private readonly Label _sha256StatusLabel = new() { AutoSize = true };

    private readonly Label _integrityLabel = new() { AutoSize = true, Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold) };
    private readonly Button _rehashButton = new() { Text = "Re&hash", AutoSize = true };
    private readonly Button _copyHashesButton = new() { Text = "Copy &hashes", AutoSize = true };

    private readonly Label _vtStatusLabel = new() { AutoSize = true, Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold) };
    private readonly Button _checkVtButton = new() { Text = "Check &VirusTotal", AutoSize = true };
    private readonly Label _vtStatsLabel = new() { AutoSize = true };
    private readonly Label _vtMetaLabel = new() { AutoSize = true };
    private readonly Button _toggleEnginesButton = new() { Text = "Engine details", AutoSize = true };
    private readonly Button _viewVtButton = new() { Text = "View VT", AutoSize = true };
    private readonly Button _copyReportButton = new() { Text = "Copy &report", AutoSize = true };
    private readonly ListView _engineList = new() { Visible = false, Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, Height = 150 };

    private bool _isUpdatingUi;
    private bool _vtConsentShown;
    private int _sortColumn = -1;
    private bool _sortAscending = true;
    private FloatingDropForm? _floatingDropForm;

    public MainForm(
        Coordinator coordinator,
        ICredentialStore credentialStore,
        IReportComposer reportComposer,
        IReferenceVerifier verifier)
    {
        _coordinator = coordinator;
        _credentialStore = credentialStore;
        _reportComposer = reportComposer;
        _verifier = verifier;

        Text = "darwinZ";
        ClientSize = new Size(980, 620);
        MinimumSize = new Size(760, 500);
        AllowDrop = true;

        BuildLayout();
        WireEvents();
        RefreshUi();
    }

    private void BuildLayout()
    {
        var topPanel = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8, 6, 8, 6), WrapContents = true };
        topPanel.Controls.AddRange(new Control[] { _addFilesButton, _clearListButton, _settingsButton, _aboutButton, _statusBanner });

        var settingsFlow = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        settingsFlow.Controls.Add(new Label { Text = "VT API Key:", AutoSize = true, Margin = new Padding(0, 6, 4, 0) });
        settingsFlow.Controls.Add(_apiKeyBox);
        settingsFlow.Controls.Add(_rememberCheck);
        settingsFlow.Controls.Add(_saveKeyButton);
        settingsFlow.Controls.Add(_forgetKeyButton);
        settingsFlow.Controls.Add(_cancelKeyButton);
        settingsFlow.Controls.Add(_keyStatusLabel);
        _settingsPanel.Controls.Add(settingsFlow);

        _queueList.Columns.Add("File", 150);
        _queueList.Columns.Add("State", 90);

        var leftButtons = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(4) };
        leftButtons.Controls.AddRange(new Control[] { _removeButton, _cancelButton });
        _split.Panel1.Controls.Add(_queueList);
        _split.Panel1.Controls.Add(leftButtons);
        _split.SplitterDistance = (int)(ClientSize.Width * 0.40);

        var rightScroll = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(10) };
        var rightStack = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 1 };

        rightStack.Controls.Add(_fileHeaderLabel);
        rightStack.Controls.Add(_fileMetaLabel);

        var refBar = new FlowLayoutPanel { AutoSize = true };
        refBar.Controls.Add(new Label { Text = "Reference hashes:", AutoSize = true, Margin = new Padding(0, 6, 6, 0) });
        refBar.Controls.Add(_pasteRefButton);
        refBar.Controls.Add(_applyRefButton);
        refBar.Controls.Add(_clearRefButton);
        rightStack.Controls.Add(refBar);
        rightStack.Controls.Add(_refInputBox);
        rightStack.Controls.Add(_refErrorLabel);

        rightStack.Controls.Add(CreateHashRow("MD5", _md5Box, _md5StatusLabel));
        rightStack.Controls.Add(CreateHashRow("SHA-1", _sha1Box, _sha1StatusLabel));
        rightStack.Controls.Add(CreateHashRow("SHA-256", _sha256Box, _sha256StatusLabel));

        var integrityBar = new FlowLayoutPanel { AutoSize = true };
        integrityBar.Controls.Add(_integrityLabel);
        integrityBar.Controls.Add(_rehashButton);
        integrityBar.Controls.Add(_copyHashesButton);
        rightStack.Controls.Add(integrityBar);

        rightStack.Controls.Add(new Label { Text = ReportComposer.IntegrityNotice, AutoSize = true, MaximumSize = new Size(640, 0) });
        rightStack.Controls.Add(new Label { Text = ReportComposer.LegacyFingerprintNotice, AutoSize = true, MaximumSize = new Size(640, 0) });

        var vtBar = new FlowLayoutPanel { AutoSize = true, Margin = new Padding(0, 8, 0, 0) };
        vtBar.Controls.Add(_vtStatusLabel);
        vtBar.Controls.Add(_checkVtButton);
        rightStack.Controls.Add(vtBar);
        rightStack.Controls.Add(_vtStatsLabel);
        rightStack.Controls.Add(_vtMetaLabel);

        var vtActions = new FlowLayoutPanel { AutoSize = true };
        vtActions.Controls.AddRange(new Control[] { _toggleEnginesButton, _viewVtButton, _copyReportButton });
        rightStack.Controls.Add(vtActions);

        _engineList.Columns.Add("Engine", 180);
        _engineList.Columns.Add("Category", 110);
        _engineList.Columns.Add("Result", 180);
        _engineList.Columns.Add("Version", 90);
        rightStack.Controls.Add(_engineList);

        rightStack.Controls.Add(new Label { Text = ReportComposer.VtNotice, AutoSize = true, MaximumSize = new Size(640, 0) });

        rightScroll.Controls.Add(rightStack);
        _split.Panel2.Controls.Add(rightScroll);

        Controls.Add(_split);
        Controls.Add(_settingsPanel);
        Controls.Add(topPanel);
    }

    private static Control CreateHashRow(string label, TextBox box, Label statusLabel)
    {
        var row = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
        row.Controls.Add(new Label { Text = label, Width = 72, Margin = new Padding(0, 6, 4, 0) });
        row.Controls.Add(box);
        var copyBtn = new Button { Text = "Copy", AutoSize = true };
        copyBtn.Click += (_, _) =>
        {
            if (!string.IsNullOrEmpty(box.Text))
            {
                Clipboard.SetText(box.Text);
            }
        };
        row.Controls.Add(copyBtn);
        row.Controls.Add(statusLabel);
        return row;
    }

    private void WireEvents()
    {
        _coordinator.StateChanged += () =>
        {
            if (!IsDisposed)
            {
                BeginInvoke(RefreshUi);
            }
        };

        DragEnter += (_, e) =>
        {
            e.Effect = e.Data?.GetDataPresent(DataFormats.FileDrop) == true
                ? DragDropEffects.Copy
                : DragDropEffects.None;
        };

        DragDrop += (_, e) =>
        {
            if (e.Data?.GetData(DataFormats.FileDrop) is string[] files)
            {
                var rejections = _coordinator.EnqueueFiles(files, true);
                if (rejections.Count > 0)
                {
                    _statusBanner.Text = $"Rejected {rejections.Count} item(s): {rejections[0].Reason}";
                }
            }
        };

        _addFilesButton.Click += (_, _) =>
        {
            using var dlg = new OpenFileDialog { Multiselect = true, Title = "Select files to inspect" };
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                _coordinator.EnqueueFiles(dlg.FileNames, true);
            }
        };

        _clearListButton.Click += (_, _) => _coordinator.ClearAll();

        _aboutButton.Click += (_, _) =>
        {
            using var dlg = new Form
            {
                Text = "About darwinZ",
                ClientSize = new Size(380, 140),
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent
            };
            var author = new Label { Text = "Author: Offy-", AutoSize = true, Location = new Point(16, 20) };
            var link = new LinkLabel { Text = "https://github.com/dejchai?tab=repositories", AutoSize = true, Location = new Point(16, 48) };
            link.LinkClicked += (_, _) => Process.Start(new ProcessStartInfo("https://github.com/dejchai?tab=repositories") { UseShellExecute = true });
            var ok = new Button { Text = "OK", DialogResult = DialogResult.OK, Location = new Point(280, 92) };
            dlg.Controls.AddRange(new Control[] { author, link, ok });
            dlg.AcceptButton = ok;
            dlg.ShowDialog(this);
        };

        _engineList.ColumnClick += (_, e) =>
        {
            if (_sortColumn == e.Column)
            {
                _sortAscending = !_sortAscending;
            }
            else
            {
                _sortColumn = e.Column;
                _sortAscending = true;
            }
            _engineList.ListViewItemSorter = new EngineColumnComparer(_sortColumn, _sortAscending);
            _engineList.Sort();
        };

        Resize += (_, _) =>
        {
            if (WindowState == FormWindowState.Minimized)
            {
                _floatingDropForm ??= new FloatingDropForm(
                    files => _coordinator.EnqueueFiles(files, true),
                    () =>
                    {
                        WindowState = FormWindowState.Normal;
                        Activate();
                    });
                _floatingDropForm.Show();
            }
            else
            {
                _floatingDropForm?.Hide();
            }
        };

        FormClosed += (_, _) =>
        {
            _floatingDropForm?.Close();
            _floatingDropForm?.Dispose();
        };

        _settingsButton.Click += (_, _) =>
        {
            _settingsPanel.Visible = !_settingsPanel.Visible;
            _rememberCheck.Checked = _credentialStore.IsRemembered;
            _keyStatusLabel.Text = string.IsNullOrWhiteSpace(_credentialStore.GetKey())
                ? "Not configured"
                : (_credentialStore.IsRemembered ? "Configured (DPAPI)" : "Configured (Session)");
        };

        _saveKeyButton.Click += (_, _) =>
        {
            _credentialStore.SaveKey(_apiKeyBox.Text, _rememberCheck.Checked, out string? warning);
            _apiKeyBox.Text = string.Empty;
            _coordinator.OnCredentialChanged();
            _keyStatusLabel.Text = warning ?? "Saved.";
        };

        _forgetKeyButton.Click += (_, _) =>
        {
            _credentialStore.ForgetKey();
            _apiKeyBox.Text = string.Empty;
            _coordinator.OnCredentialChanged();
            _keyStatusLabel.Text = "Key forgotten.";
        };

        _cancelKeyButton.Click += (_, _) => _settingsPanel.Visible = false;

        _queueList.SelectedIndexChanged += (_, _) =>
        {
            if (_isUpdatingUi) return;
            if (_queueList.SelectedItems.Count > 0 && _queueList.SelectedItems[0].Tag is Guid id)
            {
                _coordinator.SelectItem(id);
            }
        };

        _removeButton.Click += (_, _) =>
        {
            if (_coordinator.SelectedItemId is { } id) _coordinator.RemoveItem(id);
        };

        _cancelButton.Click += (_, _) =>
        {
            if (_coordinator.SelectedItemId is { } id) _coordinator.CancelItem(id);
        };

        _pasteRefButton.Click += (_, _) =>
        {
            if (Clipboard.ContainsText())
            {
                _refInputBox.Text = Clipboard.GetText();
                if (_coordinator.SelectedItemId is { } id)
                {
                    _coordinator.UpdateDraft(id, _refInputBox.Text);
                }
            }
        };

        _applyRefButton.Click += (_, _) =>
        {
            if (_coordinator.SelectedItemId is { } id)
            {
                _coordinator.ApplyReferences(id, _refInputBox.Text);
            }
        };

        _clearRefButton.Click += (_, _) =>
        {
            if (_coordinator.SelectedItemId is { } id)
            {
                _coordinator.ClearReferences(id);
            }
        };

        _rehashButton.Click += (_, _) =>
        {
            if (_coordinator.SelectedItemId is { } id) _coordinator.Rehash(id);
        };

        _copyHashesButton.Click += (_, _) =>
        {
            var item = _coordinator.GetSelectedItem();
            if (item?.HashResult?.Hashes is { } h)
            {
                Clipboard.SetText($"MD5: {h.Md5}{Environment.NewLine}SHA-1: {h.Sha1}{Environment.NewLine}SHA-256: {h.Sha256}");
            }
        };

        _checkVtButton.Click += async (_, _) =>
        {
            var item = _coordinator.GetSelectedItem();
            if (item is null) return;
            if (!_vtConsentShown)
            {
                var dr = MessageBox.Show(
                    this,
                    "Checking VirusTotal sends only the computed SHA-256 hash to virustotal.com. No file bytes, filename, or path are sent. Continue?",
                    "VirusTotal Lookup",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Information);
                if (dr != DialogResult.Yes) return;
                _vtConsentShown = true;
            }
            bool forceRefresh = item.VtResult.Status is VtStatus.Available or VtStatus.PartialReport or VtStatus.NoReportFound;
            await _coordinator.CheckVirusTotalAsync(item.Id, forceRefresh);
        };

        _toggleEnginesButton.Click += (_, _) => _engineList.Visible = !_engineList.Visible;

        _viewVtButton.Click += (_, _) =>
        {
            var item = _coordinator.GetSelectedItem();
            if (item?.HashResult?.Hashes?.Sha256 is { } sha)
            {
                Process.Start(new ProcessStartInfo($"https://www.virustotal.com/gui/file/{sha}") { UseShellExecute = true });
            }
        };

        _copyReportButton.Click += (_, _) =>
        {
            var item = _coordinator.GetSelectedItem();
            if (item is null) return;
            var report = _reportComposer.Compose(item, includeLocalPath: false);
            Clipboard.SetText(_reportComposer.FormatPlainText(report));
        };
    }

    private void RefreshUi()
    {
        _isUpdatingUi = true;
        try
        {
            var items = _coordinator.GetItemsSnapshot();
            _queueList.BeginUpdate();
            _queueList.Items.Clear();
            foreach (var item in items)
            {
                string state = item.ReadState == FileReadState.Hashing && item.TotalBytes > 0
                    ? $"Hashing {(int)(item.BytesRead * 100 / item.TotalBytes)}%"
                    : item.ReadState.ToString();
                var lvi = new ListViewItem(new[] { item.FileName, state }) { Tag = item.Id };
                if (item.Id == _coordinator.SelectedItemId)
                {
                    lvi.Selected = true;
                    lvi.BackColor = SystemColors.Highlight;
                    lvi.ForeColor = SystemColors.HighlightText;
                }
                _queueList.Items.Add(lvi);
            }
            _queueList.EndUpdate();

            var selected = _coordinator.GetSelectedItem();
            if (selected is null)
            {
                _fileHeaderLabel.Text = "No file selected";
                _fileMetaLabel.Text = string.Empty;
                _md5Box.Text = string.Empty;
                _sha1Box.Text = string.Empty;
                _sha256Box.Text = string.Empty;
                _integrityLabel.Text = "Integrity: N/A";
                _vtStatusLabel.Text = "VirusTotal: N/A";
                _vtStatsLabel.Text = string.Empty;
                _vtMetaLabel.Text = string.Empty;
                _checkVtButton.Enabled = false;
                return;
            }

            _fileHeaderLabel.Text = selected.FileName;
            _fileMetaLabel.Text = selected.HashResult?.IsSuccess == true
                ? $"{selected.HashResult.FileSizeBytes:N0} bytes | Hashed {selected.HashResult.CompletedAtUtc:yyyy-MM-dd HH:mm:ss} UTC"
                : selected.HashResult?.ErrorMessage ?? selected.ReadState.ToString();

            if (!_refInputBox.Focused)
            {
                _refInputBox.Text = selected.ReferenceDraft;
            }

            _refErrorLabel.Text = selected.ReferenceErrors.Count > 0
                ? string.Join("; ", selected.ReferenceErrors.Select(e => $"Line {e.LineNumber}: {e.Reason}"))
                : string.Empty;

            _md5Box.Text = selected.HashResult?.Hashes?.Md5 ?? string.Empty;
            _sha1Box.Text = selected.HashResult?.Hashes?.Sha1 ?? string.Empty;
            _sha256Box.Text = selected.HashResult?.Hashes?.Sha256 ?? string.Empty;

            _md5StatusLabel.Text = selected.Integrity.ByAlgorithm[HashAlgorithmKind.Md5].Status.ToString();
            _sha1StatusLabel.Text = selected.Integrity.ByAlgorithm[HashAlgorithmKind.Sha1].Status.ToString();
            _sha256StatusLabel.Text = selected.Integrity.ByAlgorithm[HashAlgorithmKind.Sha256].Status.ToString();
            _integrityLabel.Text = $"Integrity: {selected.Integrity.AggregateStatus}";

            _vtStatusLabel.Text = $"VirusTotal: {selected.VtResult.Status} ({selected.VtResult.Message})";
            _checkVtButton.Enabled = selected.ReadState == FileReadState.Done && !string.IsNullOrWhiteSpace(_credentialStore.GetKey());

            if (selected.VtResult.Data is { } vt)
            {
                string mal = vt.MaliciousCount.HasValue && vt.TotalOutcomes.HasValue
                    ? $"{vt.MaliciousCount.Value} / {vt.TotalOutcomes.Value}"
                    : "N/A";
                _vtStatsLabel.Text = $"Malicious: {mal} | Suspicious: {(vt.SuspiciousCount?.ToString() ?? "N/A")} | Reputation: {(vt.Reputation?.ToString() ?? "N/A")}";
                _vtMetaLabel.Text = $"Last analysis: {(vt.LastAnalysisDateUtc?.ToString("u") ?? "N/A")} | Retrieved: {(selected.VtResult.RetrievedAtUtc?.ToString("u") ?? "N/A")}{(selected.VtResult.IsCached ? " (Cached)" : string.Empty)}";

                _engineList.BeginUpdate();
                _engineList.Items.Clear();
                foreach (var eng in vt.EngineResults)
                {
                    _engineList.Items.Add(new ListViewItem(new[]
                    {
                        eng.EngineName,
                        eng.Category,
                        eng.Result ?? "N/A",
                        eng.EngineVersion ?? "N/A"
                    }));
                }
                _engineList.EndUpdate();
            }
            else
            {
                _vtStatsLabel.Text = string.Empty;
                _vtMetaLabel.Text = string.Empty;
                _engineList.Items.Clear();
            }
        }
        finally
        {
            _isUpdatingUi = false;
        }
    }

    private sealed class EngineColumnComparer : System.Collections.IComparer
    {
        private readonly int _col;
        private readonly bool _asc;

        public EngineColumnComparer(int col, bool asc)
        {
            _col = col;
            _asc = asc;
        }

        public int Compare(object? x, object? y)
        {
            if (x is not ListViewItem a || y is not ListViewItem b) return 0;
            string sa = _col < a.SubItems.Count ? a.SubItems[_col].Text : string.Empty;
            string sb = _col < b.SubItems.Count ? b.SubItems[_col].Text : string.Empty;
            int cmp = string.Compare(sa, sb, StringComparison.OrdinalIgnoreCase);
            return _asc ? cmp : -cmp;
        }
    }
}
