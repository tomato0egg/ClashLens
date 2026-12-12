using System.Windows;
using System.Windows.Controls;
using ClashLens.Desktop.Core;

namespace ClashLens.Desktop;

public partial class PolicyDialog : Window
{
    public RoutePolicy Policy { get; private set; } = new();

    public PolicyDialog(AppSummary app, RoutePolicy current, IEnumerable<string> proxyNames)
    {
        InitializeComponent();
        AppNameText.Text = app.Name;
        AppPathText.Text = app.Path;
        TargetInput.ItemsSource = proxyNames.ToList();
        ModeInput.SelectedValuePath = "Tag";
        ModeInput.SelectedValue = current.Mode;
        TargetInput.Text = current.Target;
        ToggleTarget(current.Mode);
    }

    private void ModeInput_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ModeInput.SelectedValue is string mode) ToggleTarget(mode);
    }

    private void ToggleTarget(string mode) => TargetPanel.Visibility = mode == "target" ? Visibility.Visible : Visibility.Collapsed;

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        var mode = ModeInput.SelectedValue as string ?? "any";
        var target = TargetInput.Text.Trim();
        if (mode == "target" && target.Length == 0)
        {
            MessageBox.Show(this, "请填写至少一个节点或代理组名称。", "缺少路径期望", MessageBoxButton.OK, MessageBoxImage.Information);
            TargetInput.Focus();
            return;
        }
        Policy = new RoutePolicy { Mode = mode, Target = target };
        DialogResult = true;
    }
}
