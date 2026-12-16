using System.IO;
using System.Text.Json;
using System.Windows;
using Microsoft.Web.WebView2.Core;

namespace Paksap.Desktop;

public partial class MainWindow : Window
{
    private readonly string settingsPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "PAKSAP", "desktop-settings.json");

    public MainWindow()
    {
        InitializeComponent();
        Loaded += MainWindow_Loaded;
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            await Browser.EnsureCoreWebView2Async();
            Browser.CoreWebView2.Settings.AreDefaultContextMenusEnabled = true;
            Browser.CoreWebView2.Settings.IsStatusBarEnabled = false;
            Browser.CoreWebView2.PermissionRequested += CoreWebView2_PermissionRequested;
            if (File.Exists(settingsPath))
            {
                using var stream = File.OpenRead(settingsPath);
                var settings = await JsonSerializer.DeserializeAsync<DesktopSettings>(stream);
                if (!string.IsNullOrWhiteSpace(settings?.ServerUrl))
                {
                    ServerAddress.Text = settings.ServerUrl;
                    NavigateToServer(settings.ServerUrl);
                }
            }
            StatusText.Text = "Secure WebView2 client ready. Camera and microphone permissions are requested when needed.";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Could not initialize the embedded browser: {ex.Message}";
        }
    }

    private void Connect_Click(object sender, RoutedEventArgs e)
    {
        var value = ServerAddress.Text.Trim();
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && !(uri.IsLoopback && uri.Scheme == Uri.UriSchemeHttp)))
        {
            MessageBox.Show(this, "Enter a valid HTTPS PAKSAP server URL. HTTP is allowed only for localhost.",
                "Invalid server address", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        NavigateToServer(uri.ToString().TrimEnd('/'));
        SaveSettings(uri.ToString().TrimEnd('/'));
    }

    private void NavigateToServer(string serverUrl)
    {
        if (Browser.CoreWebView2 is null) return;
        Browser.CoreWebView2.Navigate(serverUrl);
        StatusText.Text = $"Connected to {serverUrl}";
    }

    private void CoreWebView2_PermissionRequested(object? sender, CoreWebView2PermissionRequestedEventArgs e)
    {
        if (e.PermissionKind is not (CoreWebView2PermissionKind.Camera or CoreWebView2PermissionKind.Microphone))
        {
            e.State = CoreWebView2PermissionState.Deny;
            return;
        }
        var label = e.PermissionKind == CoreWebView2PermissionKind.Camera ? "camera" : "microphone";
        var choice = MessageBox.Show(this, $"Allow PAKSAP to use this device's {label}?",
            "PAKSAP permission", MessageBoxButton.YesNo, MessageBoxImage.Question);
        e.State = choice == MessageBoxResult.Yes ? CoreWebView2PermissionState.Allow : CoreWebView2PermissionState.Deny;
    }

    private void SaveSettings(string serverUrl)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(settingsPath)!);
        File.WriteAllText(settingsPath, JsonSerializer.Serialize(new DesktopSettings(serverUrl)));
    }

    private void Window_Closing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (Uri.TryCreate(ServerAddress.Text.Trim(), UriKind.Absolute, out var uri) &&
            (uri.Scheme == Uri.UriSchemeHttps || (uri.IsLoopback && uri.Scheme == Uri.UriSchemeHttp)))
            SaveSettings(uri.ToString().TrimEnd('/'));
    }

    private sealed record DesktopSettings(string ServerUrl);
}
