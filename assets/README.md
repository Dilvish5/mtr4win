# Windows resources

The icon is an original connected-path `m` drawn for mtr4win. The artwork, SVG,
raster assets, metadata, and generator use the project's MIT license. No stock
art, font glyphs, icon package, or external graphics library is embedded.

Regenerate all assets and both architecture-specific COFF resource objects:

```sh
python3 scripts/generate-resources.py
```

Python 3.10+ and its standard library are sufficient. The generated files are
committed so ordinary Go builds need no Python or native resource compiler.
`--check` verifies that deterministic regeneration produces the same bytes.

`app.manifest` requests ordinary user privileges, Windows 10 compatibility,
Common Controls 6 visual styles, Per Monitor V2 DPI handling, and long-path
awareness. It embeds no elevated privilege request or installation behavior.

Edit `version.json` to update Windows version information, and keep its four-part
numeric version synchronized with `app.manifest` and `internal/model/model.go`.
The `prerelease` field in `version.json` controls the prerelease flag. `app.rc` is an include-free alternative input
for standard resource compilers; it is not needed by the Go build.

`scripts/generate-resources.py` writes one conventional `.rsrc` COFF section and
architecture-appropriate image-relative relocations. No compiler, Python
interpreter, resource script, or build tool ships as an application dependency.
Go links only the `.syso` file matching the requested Windows architecture.

References: [Microsoft PE/COFF specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format),
[version resources](https://learn.microsoft.com/en-us/windows/win32/menurc/versioninfo-resource),
and [application manifests](https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests).
