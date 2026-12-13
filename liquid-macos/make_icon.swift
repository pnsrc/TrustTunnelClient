import AppKit

let dest = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: dest, withIntermediateDirectories: true)
let variants = [
    ("icon_16x16", 16), ("icon_16x16@2x", 32), ("icon_32x32", 32), ("icon_32x32@2x", 64),
    ("icon_128x128", 128), ("icon_128x128@2x", 256), ("icon_256x256", 256),
    ("icon_256x256@2x", 512), ("icon_512x512", 512), ("icon_512x512@2x", 1024)
]
for (name, pixels) in variants {
    guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels, bitsPerSample: 8,
                                     samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                     bytesPerRow: 0, bitsPerPixel: 0),
          let ctx = NSGraphicsContext(bitmapImageRep: rep)
    else { throw CocoaError(.fileWriteUnknown) }
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = ctx
    ctx.cgContext.scaleBy(x: CGFloat(pixels) / 1024, y: CGFloat(pixels) / 1024)

    let tile = NSBezierPath(roundedRect: NSRect(x: 86, y: 86, width: 852, height: 852), xRadius: 208, yRadius: 208)
    NSGradient(starting: NSColor(srgbRed: 0.06, green: 0.21, blue: 0.34, alpha: 1),
               ending: NSColor(srgbRed: 0.022, green: 0.045, blue: 0.13, alpha: 1))?.draw(in: tile, angle: -58)
    NSColor(srgbRed: 0.37, green: 0.94, blue: 1, alpha: 0.55).setStroke()
    tile.lineWidth = 9
    tile.stroke()

    for radius in [270.0, 318.0] {
        let orbital = NSBezierPath(ovalIn: NSRect(x: 512-radius, y: 512-radius, width: radius*2, height: radius*2))
        orbital.lineWidth = 8
        NSColor(srgbRed: 0.42, green: 0.98, blue: 1, alpha: 0.32).setStroke()
        orbital.stroke()
    }
    let bolt = NSBezierPath()
    bolt.move(to: NSPoint(x: 552, y: 747))
    bolt.line(to: NSPoint(x: 356, y: 477))
    bolt.line(to: NSPoint(x: 509, y: 477))
    bolt.line(to: NSPoint(x: 463, y: 276))
    bolt.line(to: NSPoint(x: 667, y: 564))
    bolt.line(to: NSPoint(x: 520, y: 564))
    bolt.close()
    NSGradient(starting: NSColor(srgbRed: 0.86, green: 1, blue: 1, alpha: 1),
               ending: NSColor(srgbRed: 0.25, green: 0.88, blue: 0.98, alpha: 1))?.draw(in: bolt, angle: -74)
    NSGraphicsContext.restoreGraphicsState()
    guard let png = rep.representation(using: .png, properties: [:]) else { throw CocoaError(.fileWriteUnknown) }
    try png.write(to: dest.appendingPathComponent(name + ".png"))
}
