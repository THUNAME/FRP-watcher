# FRP-watcher

**English** | [简体中文](README.zh.md)

An open-source tool for long-term monitoring of IPv6 Full Response Prefixes (FRP). It performs global IPv6 FRP probing and data collection using mature existing algorithms.

## Analysis Results

### Interactive Explorer

Browse any single day across ICMPv6 and the Nmap Top20 TCP / Top20 UDP ports (41 protocol-port entries) with a draggable timeline, switchable metrics, and on-demand prefix lookup:

**<https://THUNAME.github.io/FRP-watcher/>**

The page reads the same data as this repository (`analysis_data.json`, `daily_totals.json`, `protocols.json`, `as_stats.json`, per-protocol `distribution_*.json` plus the daily prefix files) and updates automatically with each daily upload. The four original protocols stay as quick tabs while the remaining ports are available from a grouped TCP/UDP selector. Below the daily prefix table, four stacked-area time series show AS and organization distributions by prefix count and address space. Stable layers are selected by whole-timeline volume; each chart keeps the top 10 real ASes/organizations, shows BGP-unmatched prefixes separately, and aggregates the remainder into Other, so the stack height equals the daily total. AS layers use their organization's colour consistently across all four charts. Dual range sliders and drag-to-zoom select the visible time window, while clickable legends spotlight individual layers. The latest Cloudflare FRP union across all four protocols is available as [CSV](server_routing/analysis/cloudflare_frp_latest.csv) and [plain text](server_routing/analysis/cloudflare_frp_latest.txt), including all ASNs mapped to Cloudflare organizations rather than only AS13335.

It shows two independent charts — daily FRP count and daily address space — plus a third chart of the daily and cumulative number of ASes the FRPs belong to, with a scope selector for daily totals, daily additions (dedup) and cumulative (dedup) figures. GitHub README files cannot execute scripts, so the timeline is served as a static GitHub Pages site. The page defaults to English; a toggle in the top bar switches to Chinese. Missing days caused by link/authentication outages are shaded on the charts and bridged with dashed lines interpolated from the adjacent measurements; the exact gap ranges are listed below each chart.

### Citation

If you find these papers useful in your research, please cite them.

1. C. Wei, Y. Liu, L. He, D. Cheng, J. Zhou. **Gungnir: Autoregressive Model for Unified Generation of IPv6 Fully Responsive Prefixes.** ICNP 2025, Seoul, South Korea, September 22-25, 2025. [doi:10.1109/ICNP65844.2025.11192425](https://doi.org/10.1109/ICNP65844.2025.11192425)
2. D. Cheng, L. He, C. Wei, Q. Yin, B. Jin, Z. Wang, X. Pan, S. Zhou, Y. Liu, S. Zhang, F. Tan, W. Liu. **Luori: Active Probing and Evaluation of Internet-Wide IPv6 Fully Responsive Prefixes.** ICNP 2024, pp. 1-12. [doi:10.1109/ICNP61940.2024.10858548](https://doi.org/10.1109/ICNP61940.2024.10858548)
3. L. He, C. Wei, D. Cheng, Q. Yin, B. Jin, Z. Wang, X. Pan, S. Zhou, Y. Liu, S. Zhang, F. Tan, W. Liu. **Do Not Fall Into the Trap: Efficiently Discovering IPv6 Fully Responsive Prefixes in the Wild.** IEEE Transactions on Networking, vol. 34, pp. 6364-6379, 2026. [doi:10.1109/TON.2026.3715537](https://doi.org/10.1109/TON.2026.3715537)

<details>
<summary>BibTeX</summary>

```bibtex
@inproceedings{Wei2025gungnir,
  title = {Gungnir: Autoregressive Model for Unified Generation of IPv6 Fully Responsive Prefixes},
  author = {Wei, Chentian and Liu, Ying and He, Lin and Cheng, Daguo and Zhou, Jiasheng},
  booktitle = {Proceedings of the 33rd IEEE International Conference on Network Protocols (ICNP 2025)},
  year = {2025},
  pages = {},
  doi = {10.1109/ICNP65844.2025.11192425},
  address = {Seoul, South Korea},
  date = {September 22-25},
}

@INPROCEEDINGS{cheng2024luori,
  author={Cheng, Daguo and He, Lin and Wei, Chentian and Yin, Qilei and Jin, Boran and Wang, Zhaoan and Pan, Xiaoteng and Zhou, Sixu and Liu, Ying and Zhang, Shenglin and Tan, Fuchao and Liu, Wenmao},
  booktitle={2024 IEEE 32nd International Conference on Network Protocols (ICNP)}, 
  title={Luori: Active Probing and Evaluation of Internet-Wide IPv6 Fully Responsive Prefixes}, 
  year={2024},
  volume={},
  number={},
  pages={1-12},
  keywords={Protocols;Current measurement;Reinforcement learning;Transforms;Routing;Optimization;IPv6;fully responsive prefix;active probing},
  doi={10.1109/ICNP61940.2024.10858548}}

@ARTICLE{11616620,
  author={He, Lin and Wei, Chentian and Cheng, Daguo and Yin, Qilei and Jin, Boran and Wang, Zhaoan and Pan, Xiaoteng and Zhou, Sixu and Liu, Ying and Zhang, Shenglin and Tan, Fuchao and Liu, Wenmao},
  journal={IEEE Transactions on Networking},
  title={Do Not Fall Into the Trap: Efficiently Discovering IPv6 Fully Responsive Prefixes in the Wild},
  year={2026},
  volume={34},
  number={},
  pages={6364-6379},
  keywords={Probes;Internet;Seeds (agriculture);Trees (botanical);Vegetation;Measurement;Ports (computers);Pediatrics;Conferences;Routing;IPv6;fully responsive prefix;active probing},
  doi={10.1109/TON.2026.3715537}}
```

</details>

### BGP IPv6 Routing Prefix Analysis

We provide comprehensive analysis of BGP-announced IPv6 Fully Responsive Prefixes (FRPs) across different protocols. The following charts show the trends over time:

#### Daily New BGP Prefixes
![BGP IPv6 Routing Prefix Count Over Time](server_routing/analysis/prefix_count.png)

#### Daily New Address Space Size
![BGP IPv6 Routing Address Space Size Over Time](server_routing/analysis/address_space.png)

#### Cumulative Address Space Size (Deduplicated)
![Cumulative BGP IPv6 Routing Address Space Size](server_routing/analysis/cumulative_address_space.png)

#### Cumulative Prefix Count (Deduplicated)
![Cumulative BGP IPv6 Routing Prefix Count](server_routing/analysis/cumulative_prefix_count.png)

### Key Features
- **Deduplicated Analysis**: All cumulative metrics are calculated after removing duplicate prefixes
- **Multi-Protocol Support**: Analysis across ICMPv6 and the Nmap Top20 TCP and Top20 UDP ports (41 protocol-port entries total)
- **Daily Updates**: Data is updated daily with new measurements
- **Visual Insights**: Clear, professional charts for easy interpretation

### Folder Structure
```plaintext
FRP-watcher/
├── server_Luori/        # FRP results from Luori server
├── server_gungnir/      # FRP results from Gungnir server
├── server_routing/      # BGP-announced FRP datasets
│   ├── ICMPv6/          # BGP FRPs under ICMPv6 probing
│   ├── TCP80/           # BGP FRPs under TCP/80 probing
│   ├── TCP443/          # BGP FRPs under TCP/443 probing
│   ├── UDP53/           # BGP FRPs under UDP/53 probing
│   └── analysis/        # Generated analysis charts and data
├── all_shortest.txt     # Take the shortest among all accumulated FRPs so far.
├── analyze_prefixes.py  # Script for generating analysis charts
├── build_daily_totals.py # Daily totals (per-day prefix count and address space) for the explorer
├── build_as_stats.py    # Daily AS/org Top-20 distributions and latest Cloudflare FRP list
├── README.md            # Project documentation (English)
└── README.zh.md         # 中文文档（Chinese documentation）
```

<!-- GUNGNIR_UPDATE_NOTES_START -->
## Latest Gungnir Scanning Update

Long-term scanning logic update (Gungnir code commit 945c1a4):

- Liveness scanning for ICMPv6, TCP80, TCP443, and UDP53 is now unified on the dual-ZMap-worker pipeline, using a shared time-window quota, on-demand integer sampling, and work-conserving scheduling.
- Default scan parameters are 5000 pps globally, 10 pps per BGP prefix on average, at most 100000 addresses per batch, and no AS-level rate limit; the four protocols run sequentially so their rates never stack.
- Both liveness scanning and granularity correction use the 75% response threshold with early stopping; the paper's 16/16 (100%) rule remains available as a configurable baseline mode.
- Trap detection keeps the dynamic initial correction length lc (target prefix length minus BGP prefix length, falling back to 8 when the difference is non-positive or unmatched), canonical parent merging, step halving on failure, and /0 boundary termination.
- Liveness scanning emits the threshold-accepted set directly and no longer applies the legacy extractor's "at least 10 responses" filter, keeping threshold semantics consistent for small address spaces.
- This round reuses the latest four-protocol snapshots from 2026-11-03 without rerunning the model; shortest-cover filtering is applied to both the inputs and the trap outputs, and unverified sibling prefixes are never merged.
- Results are published and uploaded only after all four protocols succeed; a failure in any stage prevents publishing an incomplete set.

Run ID: frp-refresh-20261106T122801Z
<!-- GUNGNIR_UPDATE_NOTES_END -->

## Citation

If you find these papers useful in your research, please cite them.

```
@inproceedings{Wei2025gungnir,
  title = {Gungnir: Autoregressive Model for Unified Generation of IPv6 Fully Responsive Prefixes},
  author = {Wei, Chentian and Liu, Ying and He, Lin and Cheng, Daguo and Zhou, Jiasheng},
  booktitle = {Proceedings of the 33rd IEEE International Conference on Network Protocols (ICNP 2025)},
  year = {2025},
  pages = {},
  doi = {10.1109/ICNP65844.2025.11192425},
  address = {Seoul, South Korea},
  date = {September 22-25},
}
```

```
@INPROCEEDINGS{cheng2024luori,
  author={Cheng, Daguo and He, Lin and Wei, Chentian and Yin, Qilei and Jin, Boran and Wang, Zhaoan and Pan, Xiaoteng and Zhou, Sixu and Liu, Ying and Zhang, Shenglin and Tan, Fuchao and Liu, Wenmao},
  booktitle={2024 IEEE 32nd International Conference on Network Protocols (ICNP)}, 
  title={Luori: Active Probing and Evaluation of Internet-Wide IPv6 Fully Responsive Prefixes}, 
  year={2024},
  volume={},
  number={},
  pages={1-12},
  keywords={Protocols;Current measurement;Reinforcement learning;Transforms;Routing;Optimization;IPv6;fully responsive prefix;active probing},
  doi={10.1109/ICNP61940.2024.10858548}}
```

```
@ARTICLE{11616620,
  author={He, Lin and Wei, Chentian and Cheng, Daguo and Yin, Qilei and Jin, Boran and Wang, Zhaoan and Pan, Xiaoteng and Zhou, Sixu and Liu, Ying and Zhang, Shenglin and Tan, Fuchao and Liu, Wenmao},
  journal={IEEE Transactions on Networking},
  title={Do Not Fall Into the Trap: Efficiently Discovering IPv6 Fully Responsive Prefixes in the Wild},
  year={2026},
  volume={34},
  number={},
  pages={6364-6379},
  keywords={Probes;Internet;Seeds (agriculture);Trees (botanical);Vegetation;Measurement;Ports (computers);Pediatrics;Conferences;Routing;IPv6;fully responsive prefix;active probing},
  doi={10.1109/TON.2026.3715537}}
```