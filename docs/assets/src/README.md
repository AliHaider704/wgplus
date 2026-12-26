# WireGuard Plus Visual Asset Pipeline

`tokens.json` is the single source of truth for the real brand palette (`#156CBC` cobalt + `#29CC97` / `#17966D` emerald), matte Swiss neutrals, typography, radii, and asset dimensions.
Never hand-edit generated SVGs, `banner.webp`, or `tokens.css`; rebuild through `scripts/build-visual-assets.ps1`.

## Commands

- Rebuild all assets + QA previews (incl. logo comparison, banner zoom, 300px thumb): `powershell -ExecutionPolicy Bypass -File .\scripts\build-visual-assets.ps1 -QaDir <dir>`
- Wrap a raw screenshot in the matte Swiss frame: `powershell -ExecutionPolicy Bypass -File .\scripts\build-visual-assets.ps1 -FrameIn <in.png|webp> -FrameOut <out.webp> -Title "Title" -Subtitle "Caption" -Theme dark`
- Export an optimized looping GIF or animated WebP: `powershell -ExecutionPolicy Bypass -File .\scripts\build-visual-assets.ps1 -GifDir <frames_dir> -GifOut <out.gif|out.webp> -Fps 12 -MaxWidth 960 -MaxKb 2048`

## Rules

- Flat matte editorial 2D only: no gradients, no glow filters, no pills, no blueprint grids, no `U+2014` em-dashes.
- Keep `docs/assets/banner.png` (`7680x3840`) untouched as the high-res master; `banner.webp` is generated surgically from it.
