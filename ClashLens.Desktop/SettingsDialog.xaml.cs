using System.Windows;

namespace ClashLens.Desktop;

public partial class SettingsDialog : Window
{
    public string Endpoint => EndpointInput.Text.Trim();
    public string Secret => SecretInput.Password;
    public Func<string, string, Task>? Connector { get; set; }

    public SettingsDialog(string endpoint)
    {
        InitializeComponent();
        EndpointInput.Text = endpoint;
        EndpointInput.SelectAll();
        EndpointInput.Focus();
    }

    public void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorText.Visibility = Visibility.Visible;
        ConnectButton.IsEnabled = true;
        ConnectButton.Content = "重新连接";
    }

    private void SetBusy(bool busy)
    {
        ConnectButton.IsEnabled = !busy;
        ConnectButton.Content = busy ? "正在连接…" : "连接并开始观察";
        ErrorText.Visibility = Visibility.Collapsed;
    }

    private async void ConnectButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(Endpoint))
        {
            ShowError("请填写 Clash 控制器地址。");
            EndpointInput.Focus();
            return;
        }
        try
        {
            SetBusy(true);
            if (Connector is null) throw new InvalidOperationException("连接服务尚未就绪。");
            await Connector(Endpoint, Secret);
            SecretInput.Clear();
            DialogResult = true;
        }
        catch (Exception error)
        {
            ShowError(error.Message);
        }
    }
}
