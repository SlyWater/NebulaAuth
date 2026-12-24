#if os(iOS)
import SwiftUI
import AVFoundation
import UIKit

struct QRScanner:UIViewControllerRepresentable {
    var onScan:(String)->Void
    func makeUIViewController(context:Context)->ScannerController { ScannerController(onScan:onScan) }
    func updateUIViewController(_ controller:ScannerController,context:Context) { }
    static func dismantleUIViewController(_ controller:ScannerController,coordinator:()) { controller.stop() }
}
final class ScannerController:UIViewController,AVCaptureMetadataOutputObjectsDelegate {
    private let session=AVCaptureSession()
    private let queue=DispatchQueue(label:"NebulaDevice.camera")
    private var preview:AVCaptureVideoPreviewLayer?
    private var completed=false
    private var stopped=false
    private let onScan:(String)->Void
    init(onScan:@escaping(String)->Void) { self.onScan=onScan; super.init(nibName:nil,bundle:nil) }
    required init?(coder:NSCoder) { fatalError("Not supported") }
    override func viewDidLoad() {
        super.viewDidLoad(); view.backgroundColor = .black
        AVCaptureDevice.requestAccess(for:.video) { [weak self] allowed in
            guard let self else { return }
            if allowed { self.queue.async { self.configure() } }
            else { DispatchQueue.main.async { self.showError("Разрешите доступ к камере в настройках iPhone или введите код вручную.") } }
        }
    }
    private func configure() {
        guard !stopped else { return }
        guard let camera=AVCaptureDevice.default(for:.video),let input=try? AVCaptureDeviceInput(device:camera),session.canAddInput(input) else { DispatchQueue.main.async { self.showError("Камера недоступна.") }; return }
        session.beginConfiguration(); session.addInput(input)
        let output=AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { session.commitConfiguration(); return }
        session.addOutput(output); output.setMetadataObjectsDelegate(self,queue:.main); output.metadataObjectTypes=[.qr]
        session.commitConfiguration()
        DispatchQueue.main.async {
            let layer=AVCaptureVideoPreviewLayer(session:self.session);layer.videoGravity = .resizeAspectFill;layer.frame=self.view.bounds
            self.view.layer.addSublayer(layer);self.preview=layer
        }
        session.startRunning()
    }
    override func viewDidLayoutSubviews() { super.viewDidLayoutSubviews(); preview?.frame=view.bounds }
    func stop() { queue.async { self.stopped=true; self.session.stopRunning() } }
    func metadataOutput(_ output:AVCaptureMetadataOutput,didOutput metadataObjects:[AVMetadataObject],from connection:AVCaptureConnection) {
        guard !completed,let code=metadataObjects.compactMap({$0 as? AVMetadataMachineReadableCodeObject}).compactMap(\.stringValue).first,code.hasPrefix("nebula-device://") else { return }
        completed=true;stop();onScan(code)
    }
    private func showError(_ text:String) { let label=UILabel(frame:view.bounds.insetBy(dx:24,dy:24));label.text=text;label.textColor = .white;label.numberOfLines=0;label.textAlignment = .center;view.addSubview(label) }
}
#endif
