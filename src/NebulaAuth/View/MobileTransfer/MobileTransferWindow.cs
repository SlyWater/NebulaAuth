using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input.Platform;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Threading;
using NebulaAuth.Model;
using NebulaAuth.Model.Mafiles.Protection;
using NebulaAuth.Model.MobileTransfer;
using Newtonsoft.Json.Linq;
using ZXing;
using ZXing.QrCode;
using ZXing.QrCode.Internal;

namespace NebulaAuth.View.MobileTransfer;

public sealed class MobileTransferWindow : Window
{
    private static readonly string[] ChannelNames =
    {
        "Через интернет — открытые хосты",
        "Локальная сеть (Wi‑Fi)"
    };

    private readonly ScrollViewer _formView;
    private readonly ScrollViewer _waitView;
    private readonly StackPanel _expiredView;
    private readonly StackPanel _successView;

    private readonly RadioButton _codesOnly = new() { GroupName = "transfer-profile", IsChecked = true };
    private readonly RadioButton _full = new() { GroupName = "transfer-profile" };
    private readonly CheckBox _passwords = new() { Content = "Передавать сохранённые пароли Steam", IsChecked = false };
    private readonly ComboBox _channels = new() { MinWidth = 260, HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly TextBlock _channelHint = new() { TextWrapping = TextWrapping.Wrap, Opacity = 0.75, FontSize = 12 };
    private readonly StackPanel _lanPanel = new() { Spacing = 4, IsVisible = false };
    private readonly ComboBox _addresses = new() { MinWidth = 220, HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly StackPanel _accountsPanel = new() { Spacing = 2 };
    private readonly List<CheckBox> _accountChecks = new();
    private readonly TextBlock _accountsLabel = new() { FontWeight = FontWeight.SemiBold };
    private readonly Button _selectAll = new() { Content = "Все" };
    private readonly Button _selectNone = new() { Content = "Ничего" };
    private readonly Button _create = new() { Content = "Создать QR-код и ждать скачивания", HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Center };
    private readonly TextBlock _formStatus = new() { TextWrapping = TextWrapping.Wrap };

    private readonly Image _qr = new() { Width = 300, Height = 300, Stretch = Stretch.Uniform };
    private readonly TextBlock _countdown = new() { FontSize = 28, FontWeight = FontWeight.Bold, HorizontalAlignment = HorizontalAlignment.Center };
    private readonly TextBlock _waitStatus = new() { HorizontalAlignment = HorizontalAlignment.Center, TextWrapping = TextWrapping.Wrap, FontWeight = FontWeight.SemiBold };
    private readonly TextBlock _waitProgress = new() { HorizontalAlignment = HorizontalAlignment.Center };
    private readonly TextBlock _waitHint = new()
    {
        TextWrapping = TextWrapping.Wrap, Opacity = 0.75, FontSize = 12, TextAlignment = TextAlignment.Center,
        Text = "На iPhone откройте NebulaAuth Device → «Импорт с ПК» → «Сканировать QR с ПК». Части шифруются по отдельности и сгорают после чтения; всё удалится через 5 минут."
    };
    private readonly TextBlock _expiredText = new() { TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Center };
    private readonly Border _checkCircle = new()
    {
        Width = 96, Height = 96, CornerRadius = new CornerRadius(48),
        Background = new SolidColorBrush(Color.Parse("#2E9D5B")),
        HorizontalAlignment = HorizontalAlignment.Center,
        Child = new TextBlock
        {
            Text = "✓", FontSize = 56, FontWeight = FontWeight.Bold, Foreground = Brushes.White,
            HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center
        }
    };
    private readonly TextBlock _successTitle = new() { Text = "Аккаунты переданы", FontSize = 22, FontWeight = FontWeight.Bold, HorizontalAlignment = HorizontalAlignment.Center };
    private readonly TextBlock _successSubtitle = new() { Text = "Все части скачаны и сожжены после чтения.", HorizontalAlignment = HorizontalAlignment.Center, TextWrapping = TextWrapping.Wrap };

    private readonly ScaleTransform _checkScale = new(0.2, 0.2);
    private readonly DispatcherTimer _uiTimer = new() { Interval = TimeSpan.FromMilliseconds(250) };
    private readonly Stopwatch _successWatch = new();
    private DispatcherTimer? _successTimer;

    private PreparedDrop? _prepared;
    private TransferDropSession? _session;
    private CancellationTokenSource? _prepareCts;
    private WriteableBitmap? _bitmap;
    private string? _ticketText;
    private bool _closed;
    private bool _busy;
    private bool _showingSuccess;

    public MobileTransferWindow()
    {
        Title = "NebulaAuth Device — передача на iPhone";
        Width = 480;
        Height = 760;
        MinWidth = 420;
        MinHeight = 620;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;

        _codesOnly.Content = new TextBlock
        {
            Text = "Только для кодов — без identity_secret и revocation_code (shared_secret, account_name, steamid, device_id)",
            TextWrapping = TextWrapping.Wrap, MaxWidth = 380
        };
        _full.Content = new TextBlock
        {
            Text = "Полный maFile — все поля, включая identity_secret, revocation_code и сессию Steam",
            TextWrapping = TextWrapping.Wrap, MaxWidth = 380
        };
        _channels.ItemsSource = ChannelNames;
        _channels.SelectedIndex = 0;
        _channels.SelectionChanged += (_, _) => UpdateChannelUi();
        _selectAll.Click += (_, _) => SetAllAccounts(true);
        _selectNone.Click += (_, _) => SetAllAccounts(false);
        _create.Click += async (_, _) => await PrepareAsync();

        _formView = BuildForm();
        _waitView = BuildWaitView();
        _expiredView = BuildExpiredView();
        _successView = BuildSuccessView();

        var root = new Grid();
        root.Children.Add(_formView);
        root.Children.Add(_waitView);
        root.Children.Add(_expiredView);
        root.Children.Add(_successView);
        Content = root;

        _uiTimer.Tick += (_, _) => UpdateWaitUi();
        Opened += async (_, _) => await LoadAccountsAsync();
        Closed += OnClosed;
        UpdateChannelUi();
    }

    private ScrollViewer BuildForm()
    {
        var panel = new StackPanel { Margin = new Thickness(24), Spacing = 10 };
        panel.Children.Add(new TextBlock { Text = "Передача на iPhone", FontSize = 22, FontWeight = FontWeight.SemiBold });
        panel.Children.Add(new TextBlock
        {
            TextWrapping = TextWrapping.Wrap, Opacity = 0.85,
            Text = "Аккаунты шифруются и делятся на части. QR-код действует 5 минут; каждая часть сгорает после прочтения."
        });
        panel.Children.Add(new TextBlock { Text = "Канал передачи", FontWeight = FontWeight.SemiBold, Margin = new Thickness(0, 6, 0, 0) });
        panel.Children.Add(_channels);
        panel.Children.Add(_channelHint);

        _lanPanel.Children.Add(new TextBlock { Text = "Адрес ПК в локальной сети", FontWeight = FontWeight.SemiBold });
        _lanPanel.Children.Add(_addresses);
        panel.Children.Add(_lanPanel);

        var accountsHeader = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto"), Margin = new Thickness(0, 6, 0, 0) };
        _accountsLabel.Text = "Аккаунты для передачи";
        accountsHeader.Children.Add(_accountsLabel);
        Grid.SetColumn(_selectNone, 1);
        _selectNone.Margin = new Thickness(6, 0, 0, 0);
        accountsHeader.Children.Add(_selectNone);
        Grid.SetColumn(_selectAll, 2);
        _selectAll.Margin = new Thickness(6, 0, 0, 0);
        accountsHeader.Children.Add(_selectAll);
        panel.Children.Add(accountsHeader);
        panel.Children.Add(new Border
        {
            BorderThickness = new Thickness(1),
            BorderBrush = new SolidColorBrush(Color.Parse("#33888888")),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(8),
            Child = new ScrollViewer { MaxHeight = 150, Content = _accountsPanel, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled }
        });

        panel.Children.Add(new TextBlock { Text = "Что передавать из maFile", FontWeight = FontWeight.SemiBold, Margin = new Thickness(0, 6, 0, 0) });
        panel.Children.Add(_codesOnly);
        panel.Children.Add(_full);
        panel.Children.Add(_passwords);
        panel.Children.Add(_create);
        panel.Children.Add(_formStatus);
        return new ScrollViewer { Content = panel, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
    }

    private ScrollViewer BuildWaitView()
    {
        var panel = new StackPanel { Margin = new Thickness(24), Spacing = 10, HorizontalAlignment = HorizontalAlignment.Stretch };
        panel.Children.Add(new TextBlock { Text = "Сканируйте QR на iPhone", FontSize = 20, FontWeight = FontWeight.SemiBold, HorizontalAlignment = HorizontalAlignment.Center });
        panel.Children.Add(new Border
        {
            Background = Brushes.White, Padding = new Thickness(8), CornerRadius = new CornerRadius(10),
            HorizontalAlignment = HorizontalAlignment.Center, Child = _qr
        });
        panel.Children.Add(_countdown);
        panel.Children.Add(_waitStatus);
        panel.Children.Add(_waitProgress);
        panel.Children.Add(_waitHint);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 4, 0, 0) };
        var copy = new Button { Content = "Копировать код" };
        copy.Click += async (_, _) =>
        {
            if (_ticketText != null && Clipboard != null) await Clipboard.SetTextAsync(_ticketText);
        };
        var cancel = new Button { Content = "Отменить и удалить части" };
        cancel.Click += async (_, _) => await CancelAndResetAsync("Передача отменена. Все части удалены.");
        buttons.Children.Add(copy);
        buttons.Children.Add(cancel);
        panel.Children.Add(buttons);
        var view = new ScrollViewer { Content = panel, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, IsVisible = false };
        return view;
    }

    private StackPanel BuildExpiredView()
    {
        var panel = new StackPanel { Margin = new Thickness(24), Spacing = 12, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, IsVisible = false };
        panel.Children.Add(new TextBlock { Text = "Время истекло", FontSize = 24, FontWeight = FontWeight.Bold, HorizontalAlignment = HorizontalAlignment.Center });
        _expiredText.Text = "5 минут прошли. Оставшиеся части удалены с открытых хостов и из памяти ПК. Создайте новый QR-код, чтобы повторить передачу.";
        panel.Children.Add(_expiredText);
        var again = new Button { Content = "Создать новый QR-код", HorizontalAlignment = HorizontalAlignment.Center };
        again.Click += async (_, _) => await CancelAndResetAsync(string.Empty);
        var close = new Button { Content = "Закрыть", HorizontalAlignment = HorizontalAlignment.Center };
        close.Click += (_, _) => Close();
        panel.Children.Add(again);
        panel.Children.Add(close);
        return panel;
    }

    private StackPanel BuildSuccessView()
    {
        _checkCircle.RenderTransformOrigin = new RelativePoint(0.5, 0.5, RelativeUnit.Relative);
        _checkCircle.RenderTransform = _checkScale;
        _checkCircle.Opacity = 0;
        _successTitle.Opacity = 0;
        _successSubtitle.Opacity = 0;
        var panel = new StackPanel { Margin = new Thickness(24), Spacing = 16, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, IsVisible = false };
        panel.Children.Add(_checkCircle);
        panel.Children.Add(_successTitle);
        panel.Children.Add(_successSubtitle);
        return panel;
    }

    private void UpdateChannelUi()
    {
        _lanPanel.IsVisible = _channels.SelectedIndex == 1;
        _channelHint.Text = _channels.SelectedIndex == 1
            ? "Части отдаются напрямую с ПК по локальной сети один раз каждая и стираются из памяти после скачивания. Оба устройства должны быть в одной Wi‑Fi сети."
            : "Части шифруются и публикуются по отдельности на открытом хостинге (VoidPaste) на 5 минут с режимом «сгорает после чтения». Нужен интернет на ПК и iPhone.";
    }

    private async Task LoadAccountsAsync()
    {
        _create.IsEnabled = false;
        try
        {
            var storage = MafileStorageService.Current;
            var files = await Task.Run(() => storage.EnumerateLoadableMafiles(storage.Layout.MafilesDirectory).ToArray());
            _accountChecks.Clear();
            _accountsPanel.Children.Clear();
            foreach (var file in files)
            {
                var check = new CheckBox { Content = file.LogicalName, IsChecked = true, Tag = file };
                check.Click += (_, _) => UpdateAccountsLabel();
                _accountChecks.Add(check);
                _accountsPanel.Children.Add(check);
            }
            _addresses.ItemsSource = LocalNetworkDropChannel.LocalAddresses();
            _addresses.SelectedIndex = 0;
            UpdateAccountsLabel();
            _formStatus.Text = files.Length == 0
                ? "Нет доступных maFiles. Добавьте аккаунты в NebulaAuth Device и откройте окно передачи снова."
                : string.Empty;
        }
        catch (Exception ex) { _formStatus.Text = "Список аккаунтов не загружен: " + ex.Message; }
        finally { if (!_closed) _create.IsEnabled = true; }
    }

    private void UpdateAccountsLabel()
    {
        var selected = _accountChecks.Count(check => check.IsChecked == true);
        _accountsLabel.Text = _accountChecks.Count == 0
            ? "Аккаунты для передачи"
            : $"Аккаунты для передачи — выбрано {selected} из {_accountChecks.Count}";
    }

    private void SetAllAccounts(bool value)
    {
        foreach (var check in _accountChecks) check.IsChecked = value;
        UpdateAccountsLabel();
    }

    private async Task PrepareAsync()
    {
        if (_busy) return;
        _formStatus.Text = string.Empty;
        if (_channels.SelectedIndex == 1 && _addresses.SelectedItem is not IPAddress)
        {
            _formStatus.Text = "Не найден адрес локальной сети. Подключите ПК к Wi‑Fi или выберите канал «через интернет».";
            return;
        }
        var selected = _accountChecks.Where(check => check.IsChecked == true).Select(check => (AccountFile)check.Tag!).ToArray();
        if (selected.Length == 0)
        {
            _formStatus.Text = "Отметьте хотя бы один аккаунт.";
            return;
        }
        var includePasswords = _passwords.IsChecked == true;
        var profile = _full.IsChecked == true ? TransferProfile.Full : TransferProfile.CodesOnly;
        _busy = true;
        _create.IsEnabled = false;
        _prepareCts?.Cancel();
        _prepareCts?.Dispose();
        _prepareCts = new CancellationTokenSource();
        PreparedDrop? prepared = null;
        TransferDropSession? session = null;
        try
        {
            _formStatus.Text = "Шифрование частей…";
            var storage = MafileStorageService.Current;
            var accounts = await Task.Run(() => selected.Select(file =>
            {
                var json = Encoding.UTF8.GetString(storage.ReadFile(file.Path));
                string? password = null;
                if (includePasswords)
                {
                    var data = JObject.Parse(json);
                    var login = data.Properties().FirstOrDefault(p => p.Name.Replace("_", string.Empty).Equals("AccountName", StringComparison.OrdinalIgnoreCase))?.Value.Value<string>();
                    if (!string.IsNullOrEmpty(login)) password = SteamPasswords.Get(login);
                }
                return new TransferSourceAccount(file.LogicalName, json, password);
            }).ToArray());
            if (_closed) return;
            prepared = TransferDrop.Prepare(accounts, profile, includePasswords);
            IDropChannel channel = _channels.SelectedIndex == 1
                ? new LocalNetworkDropChannel((IPAddress)_addresses.SelectedItem!)
                : new VoidPasteDropChannel();
            session = new TransferDropSession(prepared, channel);
            _formStatus.Text = _channels.SelectedIndex == 1
                ? $"Запуск локального сервера… частей: {prepared.PartCount}"
                : $"Публикация частей на открытом хосте… частей: {prepared.PartCount}";
            await session.StartAsync(_prepareCts.Token);
            if (_closed) { await session.DisposeAsync(); return; }
            _prepared = prepared;
            _session = session;
            _ticketText = session.Ticket;
            prepared = null;
            session = null;
            ShowQr(_ticketText);
            _waitStatus.Text = "Ожидание скачивания…";
            _waitProgress.Text = $"Получено частей: 0 из {_prepared.PartCount}";
            _showingSuccess = false;
            _formView.IsVisible = false;
            _expiredView.IsVisible = false;
            _successView.IsVisible = false;
            _waitView.IsVisible = true;
            UpdateWaitUi();
            _uiTimer.Start();
        }
        catch (Exception ex)
        {
            if (session != null) await session.DisposeAsync();
            else prepared?.Dispose();
            if (!_closed) _formStatus.Text = "Передача не запущена: " + ex.Message;
        }
        finally
        {
            _busy = false;
            if (!_closed) _create.IsEnabled = true;
        }
    }

    private void UpdateWaitUi()
    {
        if (_session == null || _showingSuccess || _closed) return;
        var progress = _session.Progress;
        if (progress.Completed) { BeginSuccess(progress); return; }
        if (progress.Expired) { ShowExpired(); return; }
        var remaining = progress.Remaining;
        _countdown.Text = $"{(int)remaining.TotalMinutes:00}:{remaining.Seconds:00}";
        if (remaining <= TimeSpan.Zero) _waitStatus.Text = "Время вышло, удаляем части…";
        else if (progress.ConsumedParts == 0) _waitStatus.Text = "Ожидание скачивания…";
        else if (progress.ConsumedParts < progress.TotalParts) _waitStatus.Text = "Часть получена и сожжена. Ждём остальные…";
        _waitProgress.Text = $"Получено частей: {progress.ConsumedParts} из {progress.TotalParts}";
    }

    private void BeginSuccess(DropProgress progress)
    {
        if (_showingSuccess) return;
        _showingSuccess = true;
        _uiTimer.Stop();
        var session = _session;
        _session = null;
        _prepared = null;
        _ticketText = null;
        if (session != null) _ = session.DisposeAsync().AsTask();
        ClearQr();
        _waitView.IsVisible = false;
        _formView.IsVisible = false;
        _expiredView.IsVisible = false;
        _successView.IsVisible = true;
        var stamp = progress.DownloadedAt?.ToLocalTime().ToString("HH:mm:ss");
        _successTitle.Text = "Аккаунты переданы";
        _successSubtitle.Text = string.IsNullOrEmpty(stamp)
            ? "Все части скачаны и сожжены после чтения."
            : $"Все части скачаны в {stamp} и сожжены после чтения.";
        _checkCircle.Opacity = 0;
        _successTitle.Opacity = 0;
        _successSubtitle.Opacity = 0;
        _checkScale.ScaleX = 0.2;
        _checkScale.ScaleY = 0.2;
        _successWatch.Restart();
        _successTimer?.Stop();
        _successTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(16) };
        _successTimer.Tick += (_, _) => UpdateSuccessAnimation();
        _successTimer.Start();
    }

    private void UpdateSuccessAnimation()
    {
        var ms = _successWatch.Elapsed.TotalMilliseconds;
        const double c1 = 1.70158, c3 = c1 + 1;
        var t = Math.Min(1, ms / 650.0);
        var eased = 1 + c3 * Math.Pow(t - 1, 3) + c1 * Math.Pow(t - 1, 2);
        var scale = 0.2 + 0.8 * eased;
        _checkScale.ScaleX = Math.Max(0.05, scale);
        _checkScale.ScaleY = Math.Max(0.05, scale);
        _checkCircle.Opacity = Math.Min(1, t * 1.4);
        var text = Math.Clamp((ms - 350) / 450.0, 0, 1);
        _successTitle.Opacity = text;
        _successSubtitle.Opacity = text;
        if (ms >= 2400)
        {
            _successTimer?.Stop();
            if (!_closed) Close();
        }
    }

    private void ShowExpired()
    {
        _uiTimer.Stop();
        if (!_waitView.IsVisible) return;
        _waitView.IsVisible = false;
        _expiredView.IsVisible = true;
        var session = _session;
        _session = null;
        _prepared = null;
        _ticketText = null;
        if (session != null) _ = session.DisposeAsync().AsTask();
        ClearQr();
    }

    private async Task CancelAndResetAsync(string message)
    {
        _uiTimer.Stop();
        _successTimer?.Stop();
        _successTimer = null;
        _showingSuccess = false;
        var session = _session;
        _session = null;
        _prepared = null;
        _ticketText = null;
        if (session != null)
        {
            try { await session.DisposeAsync(); } catch (Exception) { }
        }
        ClearQr();
        _waitView.IsVisible = false;
        _expiredView.IsVisible = false;
        _successView.IsVisible = false;
        _formView.IsVisible = true;
        _formStatus.Text = message;
        if (!_closed) _create.IsEnabled = true;
    }

    private void OnClosed(object? sender, EventArgs e)
    {
        _closed = true;
        _uiTimer.Stop();
        _successTimer?.Stop();
        _prepareCts?.Cancel();
        _prepareCts?.Dispose();
        _prepareCts = null;
        var session = _session;
        _session = null;
        _prepared = null;
        _ticketText = null;
        if (session != null) _ = session.DisposeAsync().AsTask();
        ClearQr();
    }

    private void ClearQr()
    {
        _qr.Source = null;
        _bitmap?.Dispose();
        _bitmap = null;
    }

    private void ShowQr(string text)
    {
        const int size = 520;
        var hints = new Dictionary<EncodeHintType, object>
        {
            { EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.L },
            { EncodeHintType.CHARACTER_SET, "UTF-8" },
            { EncodeHintType.MARGIN, 1 }
        };
        var matrix = new QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size, hints);
        var pixels = new byte[size * size * 4];
        for (var y = 0; y < size; y++)
        for (var x = 0; x < size; x++)
        {
            var i = (y * size + x) * 4;
            byte color = matrix[x, y] ? (byte)0 : (byte)255;
            pixels[i] = color; pixels[i + 1] = color; pixels[i + 2] = color; pixels[i + 3] = 255;
        }
        var bitmap = new WriteableBitmap(new PixelSize(size, size), new Vector(96, 96), PixelFormat.Bgra8888, AlphaFormat.Opaque);
        using (var buffer = bitmap.Lock())
        {
            for (var row = 0; row < size; row++)
                System.Runtime.InteropServices.Marshal.Copy(pixels, row * size * 4, buffer.Address + row * buffer.RowBytes, size * 4);
        }
        _bitmap?.Dispose();
        _bitmap = bitmap;
        _qr.Source = bitmap;
    }
}
