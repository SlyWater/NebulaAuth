using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Input.Platform;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using NebulaAuth.Model;
using NebulaAuth.Model.Mafiles.Protection;
using NebulaAuth.Model.MobileTransfer;
using Newtonsoft.Json.Linq;
using ZXing;
using ZXing.QrCode;

namespace NebulaAuth.View.MobileTransfer;

public sealed class MobileTransferWindow : Window
{
    private readonly TextBlock _status = new() { TextWrapping=TextWrapping.Wrap };
    private readonly TextBox _code = new() { IsReadOnly=true, Watermark="Код появится после подготовки", TextWrapping=TextWrapping.Wrap };
    private readonly Image _qr = new() { Width=340, Height=340, Stretch=Stretch.Uniform };
    private readonly CheckBox _passwords = new() { Content="Включить сохранённые пароли Steam", IsChecked=false };
    private readonly ComboBox _addresses = new() { MinWidth=220 };
    private readonly Button _create = new() { Content="Подготовить архив" };
    private readonly Button _save = new() { Content="Сохранить архив…", IsEnabled=false };
    private readonly Button _share = new() { Content="Передать по Wi-Fi", IsEnabled=false };
    private TransferPackage? _package;
    private LocalTransferServer? _server;
    private WriteableBitmap? _bitmap;
    private bool _closed;

    public MobileTransferWindow()
    {
        Title="NebulaAuth Device — передача на iPhone";
        Width=560; Height=810; MinWidth=440; MinHeight=600;
        WindowStartupLocation=WindowStartupLocation.CenterOwner;
        _addresses.ItemsSource=LocalTransferServer.LocalAddresses();
        _addresses.SelectedIndex=0;
        var stop=new Button { Content="Остановить передачу" };
        var copy=new Button { Content="Скопировать код" };
        var panel=new StackPanel { Margin=new Thickness(24), Spacing=12 };
        panel.Children.Add(new TextBlock { Text="Перенос аккаунтов на iPhone", FontSize=22, FontWeight=FontWeight.SemiBold });
        panel.Children.Add(new TextBlock { Text="Передаются все активные maFiles. Архив зашифрован; код храните отдельно. На iPhone откройте «Импорт с ПК»: отсканируйте QR для Wi-Fi или откройте архив через «Файлы» и введите код. Это разовый перенос, без постоянной синхронизации.", TextWrapping=TextWrapping.Wrap });
        panel.Children.Add(_passwords);
        panel.Children.Add(_create);
        panel.Children.Add(new StackPanel { Orientation=Orientation.Horizontal, Spacing=8, Children={ _save, copy } });
        panel.Children.Add(new TextBlock { Text="Код расшифровки архива:" });
        panel.Children.Add(_code);
        panel.Children.Add(new StackPanel { Orientation=Orientation.Horizontal, Spacing=8, Children={ _addresses, _share } });
        panel.Children.Add(new Border { Background=Brushes.White, Padding=new Thickness(12), HorizontalAlignment=HorizontalAlignment.Center, Child=_qr });
        panel.Children.Add(_status); panel.Children.Add(stop);
        Content=new ScrollViewer { Content=panel, HorizontalScrollBarVisibility=Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled };
        _create.Click += async (_,_) => await PrepareAsync();
        _save.Click += async (_,_) => await SaveAsync();
        _share.Click += (_,_) => StartShare();
        copy.Click += async (_,_) => { if (_package != null && Clipboard != null) await Clipboard.SetTextAsync(_package.KeyText); };
        stop.Click += (_,_) => { StopSharing(); _status.Text="Передача по сети остановлена. Архив и отдельный код ещё можно сохранить."; if (_package != null) ShowQr(_package.Ticket()); };
        Closed += (_,_) => { _closed=true; StopSharing(); _package?.Dispose(); _bitmap?.Dispose(); _code.Text=""; _qr.Source=null; };
    }
    private async Task PrepareAsync()
    {
        _create.IsEnabled=false; _save.IsEnabled=false; _share.IsEnabled=false;
        StopSharing();
        try
        {
            var includePasswords=_passwords.IsChecked == true;
            var storage=MafileStorageService.Current;
            var package=await Task.Run(() => TransferArchive.Create(storage.EnumerateLoadableMafiles(storage.Layout.MafilesDirectory).Select(file =>
            {
                var json=Encoding.UTF8.GetString(storage.ReadFile(file.Path));
                string? password=null;
                if (includePasswords)
                {
                    var data=JObject.Parse(json);
                    var login=data.Properties().FirstOrDefault(p=>p.Name.Replace("_", "").Equals("AccountName",StringComparison.OrdinalIgnoreCase))?.Value.Value<string>();
                    password=SteamPasswords.Get(login);
                }
                return new TransferMafile(file.LogicalName,json,password);
            })));
            if (_closed) { package.Dispose(); return; }
            _package?.Dispose(); _package=package;
            _code.Text=package.KeyText;
            ShowQr(package.Ticket());
            _save.IsEnabled=true; _share.IsEnabled=true;
            _status.Text="Архив готов. Этот QR содержит код для открытия файла. Нажмите «Передать по Wi-Fi», чтобы QR также загрузил архив с ПК. Код даёт доступ ко всем передаваемым аккаунтам.";
        }
        catch (Exception ex) { _status.Text="Подготовка не выполнена: "+ex.Message; }
        finally { if (!_closed) _create.IsEnabled=true; }
    }
    private async Task SaveAsync()
    {
        if (_package == null) return;
        try
        {
            var file=await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title="Зашифрованный перенос NebulaAuth", SuggestedFileName="accounts.nebula-transfer.zip",
                FileTypeChoices=[new FilePickerFileType("NebulaAuth transfer") { Patterns=["*.zip"] }], ShowOverwritePrompt=true
            });
            if (file == null) return;
            await using var stream=await file.OpenWriteAsync();
            stream.SetLength(0); await stream.WriteAsync(_package.Archive);
            _status.Text="Архив сохранён. Передайте его на iPhone и введите показанный код или отсканируйте QR с кодом. Системный ключ ПК в архив не включён.";
        }
        catch (Exception ex) { _status.Text="Архив не сохранён: "+ex.Message; }
    }
    private void StartShare()
    {
        if (_package == null) return;
        try
        {
            StopSharing();
            if (_addresses.SelectedItem is not IPAddress address) throw new InvalidOperationException("Не найден локальный адрес. Подключите ПК к той же Wi-Fi/локальной сети, что и iPhone.");
            var server=new LocalTransferServer(address,_package.Archive); _server=server;
            ShowQr(_package.Ticket(server.DownloadUrl));
            _status.Text="Откройте сканер в NebulaAuth Device на iPhone. ПК и iPhone должны быть в одной сети. QR действует 5 минут и на одну загрузку. Не показывайте QR посторонним.";
            _=ObserveAsync(server);
        }
        catch (Exception ex) { _status.Text="Передача не запущена: "+ex.Message; }
    }
    private async Task ObserveAsync(LocalTransferServer server)
    {
        try { await server.Completion; }
        catch (Exception) { }
        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (!_closed && ReferenceEquals(_server,server))
                _status.Text=server.WasDownloaded ? "Архив передан. Сервер закрыт. Подтвердите импорт на iPhone." : "Время передачи истекло или передача остановлена. Для нового QR нажмите «Передать по Wi-Fi».";
        });
    }
    private void StopSharing() { _server?.Dispose(); _server=null; }
    private void ShowQr(string text)
    {
        var matrix=new QRCodeWriter().encode(text,BarcodeFormat.QR_CODE,420,420);
        var pixels=new byte[420*420*4];
        for (var y=0;y<420;y++) for (var x=0;x<420;x++)
        {
            var i=(y*420+x)*4; var color=matrix[x,y] ? (byte)0 : (byte)255;
            pixels[i]=color; pixels[i+1]=color; pixels[i+2]=color; pixels[i+3]=255;
        }
        var bitmap=new WriteableBitmap(new PixelSize(420,420),new Vector(96,96),PixelFormat.Bgra8888,AlphaFormat.Opaque);
        using (var buffer=bitmap.Lock())
            for (var row=0;row<420;row++) Marshal.Copy(pixels,row*420*4,buffer.Address+row*buffer.RowBytes,420*4);
        _qr.Source=bitmap; _bitmap?.Dispose(); _bitmap=bitmap;
    }
}
