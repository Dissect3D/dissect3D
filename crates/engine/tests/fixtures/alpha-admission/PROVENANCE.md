# PNG alpha admission vectors

Generated and inspected on Windows x86-64 with OpenCV `4.11.0.86`.
The reference decodes the PNG with `IMREAD_UNCHANGED`, applies the
PartCrafter 2,000-pixel extent calculation and `INTER_AREA`, normalizes
16-bit alpha to 8 bits, and counts the outer bins of the 20-bin histogram.
The two original 4,000 × 2 PNGs use 80 leading pixels on each row.
For the tie case, they alternate alpha 12 and 13. For the control,
all 80 use alpha 12. The remaining pixels use alpha 255.

| Vector | Resized extent | Dark | Light | Minimum per bin | Valid |
| --- | --- | ---: | ---: | ---: | --- |
| `dark-control` | 2000 × 1 | 40 | 1960 | 20 | yes |
| `half-way-conflict` | 2000 × 1 | 0 | 1960 | 20 | no |
| `rgba16-2x-dark-tie` | 2000 × 1 | 0 | 1960 | 20 | no |
| `rgba16-2x-light-tie` | 2000 × 1 | 1960 | 40 | 20 | yes |
| `rgba8-fractional-dark` | 2000 × 8 | 208 | 15600 | 160 | yes |
| `rgba8-fractional-light` | 1999 × 18 | 34686 | 594 | 360 | yes |
| `rgba16-fractional-dark` | 2000 × 8 | 208 | 15600 | 160 | yes |
| `rgba8-integer-3x` | 2000 × 1 | 0 | 1966 | 20 | no |
| `rgba8-thin` | 2000 × 0 | — | — | — | no |
| `rgba16-cutoffs` | 100 × 1 | 1 | 99 | 1 | yes |
| `rgba16-below-light-cutoff` | 100 × 1 | 1 | 0 | 1 | no |

All images are synthetic. The fixture PNGs keep their original binary
bytes across checkouts.
[OpenCV 4.11.0 area resize](https://github.com/opencv/opencv/blob/4.11.0/modules/imgproc/src/resize.cpp)
