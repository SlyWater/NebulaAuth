#!/usr/bin/env python3
"""Validate the app bundle and the URL scheme used by iPhone's Camera app."""
import plistlib
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1]) as archive:
    names = archive.namelist()
    main_plists = [name for name in names if name.startswith('Payload/') and name.count('/') == 2 and name.endswith('.app/Info.plist')]
    if len(main_plists) != 1:
        raise SystemExit('Expected exactly one app in Payload/')
    info_path = main_plists[0]
    info = plistlib.loads(archive.read(info_path))
    schemes = [scheme for item in info.get('CFBundleURLTypes', []) for scheme in item.get('CFBundleURLSchemes', [])]
    if 'nebula-device' not in schemes:
        raise SystemExit('Missing nebula-device URL handler: Camera could not open this app')
    executable = info_path.removesuffix('Info.plist') + info['CFBundleExecutable']
    binary = archive.read(executable)
    if binary[:4] != bytes.fromhex('cffaedfe'):
        raise SystemExit('Expected a 64-bit Mach-O executable')
    cpu_type = int.from_bytes(binary[4:8], 'little')
    if cpu_type != 0x0100000C:
        raise SystemExit('Expected an arm64 iPhone executable')
    print('IPA verified:', info['CFBundleIdentifier'], 'arm64, nebula-device URL scheme registered')
