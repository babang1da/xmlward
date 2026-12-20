Wall time in seconds (best of 3) / peak memory in MB. Files: wiki 124 MB, osm 97 MB, svg 48 MB. Load average before/after: 6.8, 9.8, 11.8 / 10.6, 8.1, 9.9.

**Wikipedia slice**

| task | xmlward | xmllint (libxml2) | Python lxml | ElementTree |
|---|---|---|---|---|
| parse (build the tree, no output) | 0.47 s / 19 MB | 1.28 s / 340 MB | 1.38 s / 356 MB | 2.28 s / 398 MB |
| stream (no tree, count elements) | 0.44 s / 19 MB | 0.85 s / 19 MB | 1.80 s / 356 MB | 2.26 s / 19 MB |
| --format | 1.14 s / 168 MB | 1.54 s / 267 MB | 1.83 s / 518 MB | 4.34 s / 526 MB |
| XPath count | 1.08 s / 206 MB | 2.05 s / 352 MB | 1.90 s / 368 MB | - |
| --c14n | 1.23 s / 321 MB | 2.04 s / 575 MB | 2.27 s / 591 MB | - |

**OpenStreetMap**

| task | xmlward | xmllint (libxml2) | Python lxml | ElementTree |
|---|---|---|---|---|
| parse (build the tree, no output) | 0.72 s / 19 MB | 4.36 s / 1638 MB | 6.17 s / 1651 MB | 6.51 s / 1019 MB |
| stream (no tree, count elements) | 0.83 s / 19 MB | 1.91 s / 19 MB | 7.49 s / 1652 MB | 5.51 s / 32 MB |
| --format | 2.11 s / 463 MB | 5.98 s / 1427 MB | 7.07 s / 1633 MB | 14.39 s / 1019 MB |
| XPath count | 1.94 s / 567 MB | 5.42 s / 1663 MB | 6.86 s / 1677 MB | - |
| --c14n | 2.38 s / 667 MB | 6.79 s / 1842 MB | 8.59 s / 1856 MB | - |

**big SVG**

| task | xmlward | xmllint (libxml2) | Python lxml | ElementTree |
|---|---|---|---|---|
| parse (build the tree, no output) | 0.14 s / 19 MB | 0.62 s / 117 MB | 0.66 s / 131 MB | 0.83 s / 103 MB |
| stream (no tree, count elements) | 0.15 s / 19 MB | 0.38 s / 19 MB | 0.99 s / 131 MB | 0.79 s / 21 MB |
| --format | 0.37 s / 68 MB | 0.85 s / 118 MB | 1.09 s / 223 MB | 1.51 s / 104 MB |
| XPath count | 0.38 s / 67 MB | 0.96 s / 120 MB | 0.89 s / 134 MB | - |
| --c14n | 1.20 s / 113 MB | 1.97 s / 210 MB | 1.49 s / 224 MB | - |
