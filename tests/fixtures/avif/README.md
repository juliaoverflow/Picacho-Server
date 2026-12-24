Made with `avifenc -s 4 -q 95` (libavif) from one 64x48 PNG: red `200,10,10`
over blue `10,10,200` side by side, and green `10,180,10` in the bottom 16
rows, at half opacity in the pictures with alpha.

| File | Options |
|---|---|
| `photo.avif` | `-y 420` |
| `odd.avif` | `-y 420`, cut to 63x47 |
| `half.avif` | `-y 422` |
| `clear10.avif` | `-y 444 -d 10`, alpha |
| `premultiplied.avif` | `-y 444 -p`, alpha |
| `gray.avif` | `-y 400` |
| `turned.avif` | `-y 420 -r limited --irot 1 --imir 1` |
| `identity.avif`, `ycgco.avif` | `--cicp 1/13/0`, `--cicp 1/13/8` |
| `p3.avif` | `--cicp 12/13/6` |
| `grid.avif` | `--grid 2x1`, from 128x64 red |
| `tiles.avif` | `-y 420 --grid 3x2`, from the same picture at 192x128, green from row 100 |
| `tiles-alpha.avif` | `-y 444 -d 10 --qalpha 100 --grid 2x2 --irot 1`, the same with alpha |
| `pq.avif`, `hlg.avif` | `-q 100 -y 444 -d 10`, `--cicp 9/16/9` and `9/18/9`, from code values `130,130,130` and `191,191,191` side by side over `140,90,60` |
