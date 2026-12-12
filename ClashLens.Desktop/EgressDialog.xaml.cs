using System.Windows;
using System.Windows.Controls;
using ClashLens.Desktop.Core;

namespace ClashLens.Desktop;

public partial class EgressDialog : Window
{
    private EgressInventory _inventory = new();

    public EgressDialog(EgressInventory inventory)
    {
        InitializeComponent();
        Update(inventory);
    }

    public void Update(EgressInventory inventory)
    {
        _inventory = inventory;
        InventoryStatusText.Text = inventory.Message.Length > 0 ? inventory.Message : "等待真实采集结果";
        InterfacesTab.Header = $"网络接口 · {inventory.Interfaces.Count}";
        RoutesTab.Header = $"默认路由 · {inventory.DefaultRoutes.Count}";
        ProxiesTab.Header = $"系统代理配置 · {inventory.SystemProxies.Count}";
        ServicesTab.Header = $"本机监听 · {inventory.LocalServices.Count}";
        InterfacesGrid.ItemsSource = inventory.Interfaces;
        RoutesGrid.ItemsSource = inventory.DefaultRoutes;
        ProxiesGrid.ItemsSource = inventory.SystemProxies;
        FilterServices();
    }

    private void FilterServices()
    {
        if (ServicesGrid is null || ServiceSearch is null) return;
        var query = ServiceSearch.Text.Trim();
        ServicesGrid.ItemsSource = _inventory.LocalServices.Where(service =>
            (CandidateCheck.IsChecked != true || service.ProxyCandidate) &&
            (query.Length == 0 || $"{service.ProcessLabel} {service.Path} {service.Pid} {service.LocalIp} {service.LocalPort} {service.Network}".Contains(query, StringComparison.OrdinalIgnoreCase))).ToList();
    }

    private void Filter_Changed(object sender, RoutedEventArgs e) => FilterServices();
    private void ServiceSearch_TextChanged(object sender, TextChangedEventArgs e) => FilterServices();
    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();
}
