namespace DarwinZ.Windows.UI;

public sealed class FloatingDropForm : Form
{
    public FloatingDropForm(Action<string[]> onFilesDropped, Action onRestoreRequested)
    {
        FormBorderStyle = FormBorderStyle.FixedToolWindow;
        TopMost = true;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual;
        ClientSize = new Size(120, 64);
        Text = "darwinZ Drop";
        AllowDrop = true;

        var label = new Label
        {
            Dock = DockStyle.Fill,
            Text = "Drop files here\n(Click to restore)",
            TextAlign = ContentAlignment.MiddleCenter,
            Font = new Font(SystemFonts.DefaultFont.FontFamily, 8.5f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };

        label.Click += (_, _) => onRestoreRequested();
        Click += (_, _) => onRestoreRequested();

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
                onFilesDropped(files);
                onRestoreRequested();
            }
        };

        Controls.Add(label);

        var area = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1024, 768);
        Location = new Point(area.Right - Width - 20, area.Bottom - Height - 20);
    }
}
