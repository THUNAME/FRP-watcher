# FRP-watcher

[English](README.md) | **简体中文**

一个用于长期监测 IPv6 全响应前缀（FRP, Fully Responsive Prefix）的开源工具。基于成熟的现有算法完成全球范围的 IPv6 FRP 探测与数据采集。

## 分析结果

### 在线交互浏览

拖动时间轴即可查看任意一天的探测结果，覆盖 ICMPv6 与 Nmap Top20 TCP / Top20 UDP 常见端口（共 41 项），支持指标切换与当日前缀检索：

**<https://THUNAME.github.io/FRP-watcher/>**

页面数据与仓库同源（`analysis_data.json`、`daily_totals.json`、`protocols.json`、`as_stats.json`、分协议 `distribution_*.json` 与逐日前缀文件），随每日上传自动更新。原有四协议保留为快捷标签，其余端口通过按 TCP / UDP 分组的“更多协议”选择器切换。前缀列表下方新增四张堆叠面积时间序列图：AS/组织分别按前缀数量和地址空间展示。各图按整个观测期总量选取固定的 Top 10 个真实 AS/组织，BGP 未匹配前缀单独成层，其余真实聚合为 Other，堆叠总高度等于当日全量。AS 层使用其所属组织的颜色，并在四张图中保持一致；可用双滑块或图上框选缩放日期区间，点击图例可高亮对应图层。最新 Cloudflare FRP 四协议并集提供 [CSV](server_routing/analysis/cloudflare_frp_latest.csv) 和[纯前缀 TXT](server_routing/analysis/cloudflare_frp_latest.txt)，覆盖组织映射中的所有 Cloudflare ASN，而不只 AS13335。

页面含两张独立图表——每日 FRP 数量与每日地址空间，第三张图展示 FRP 所属 AS 数（每日涉及 AS 数 + 累计 AS 数）并附当日 Top AS，可切换“每日全量 / 每日新增（去重）/ 累计（去重）”三种口径（三种口径的数据与图表全部保留，分别对应每日结果文件全量、相对历史累计集合的新增量、以及累计去重值），页面默认英文，右上角可切换中文。因链路/认证断联造成的无数据日期会在图上以灰色带标出，曲线用虚线按相邻日期插值跨接，具体缺口区间列在每张图下方。GitHub 的 README 不支持脚本交互，因此时间轴以 GitHub Pages 静态站点托管。

### 引用

如果您在研究中用到这些论文，请引用。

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

### BGP IPv6 路由前缀分析

我们对不同协议下 BGP 宣告的 IPv6 全响应前缀（FRP）进行持续分析，下图展示各项指标随时间变化的趋势：

#### 每日新增 BGP 前缀
![BGP IPv6 路由前缀数量随时间变化](server_routing/analysis/prefix_count.png)

#### 每日新增地址空间规模
![BGP IPv6 路由地址空间规模随时间变化](server_routing/analysis/address_space.png)

#### 累计地址空间规模（去重）
![累计 BGP IPv6 路由地址空间规模](server_routing/analysis/cumulative_address_space.png)

#### 累计前缀数量（去重）
![累计 BGP IPv6 路由前缀数量](server_routing/analysis/cumulative_prefix_count.png)

### 核心特性
- **去重分析**：所有累计指标均在去除重复前缀后计算
- **多协议支持**：覆盖 ICMPv6 与 Nmap Top20 TCP、Top20 UDP 常见端口（共 41 个协议-端口项）
- **每日更新**：每天随新的测量结果更新数据
- **可视化洞察**：提供清晰、专业的图表，便于解读

### 目录结构
```plaintext
FRP-watcher/
├── server_Luori/        # Luori 服务器的 FRP 结果
├── server_gungnir/      # Gungnir 服务器的 FRP 结果
├── server_routing/      # BGP 宣告的 FRP 数据集
│   ├── ICMPv6/          # ICMPv6 探测下的 BGP FRP
│   ├── TCP80/           # TCP/80 探测下的 BGP FRP
│   ├── TCP443/          # TCP/443 探测下的 BGP FRP
│   ├── UDP53/           # UDP/53 探测下的 BGP FRP
│   └── analysis/        # 生成的分析图表与数据
├── all_shortest.txt     # 取目前所有累计 FRP 中最短的前缀
├── analyze_prefixes.py  # 生成分析图表的脚本
├── build_daily_totals.py # 统计每日全量 FRP 数量与地址空间（供页面两张图使用）
├── build_as_stats.py    # 生成 AS/组织 Top10 分布及最新 Cloudflare FRP 清单
└── README.md            # 英文项目文档（本中文页面为 README.zh.md）
```

<!-- GUNGNIR_UPDATE_NOTES_START -->
## 最新的 Gungnir 扫描更新

本次长期检测逻辑更新（Gungnir 代码提交 945c1a4）：

- ICMPv6、TCP80、TCP443、UDP53 的活跃性扫描统一接入双 ZMap worker 流水线，使用共享时间窗配额、按需整数采样和工作保守（work-conserving）调度。
- 默认扫描参数为全局 5000 pps、每个 BGP 前缀平均 10 pps、每批最多 100000 个地址、AS 层不限速；四协议串行执行，避免协议之间速率叠加。
- 本轮活跃性扫描与粒度校正（Granularity Correction）均使用 75% 响应阈值并支持提前停止；论文中的 16/16（100%）规则仍作为可配置的基准模式保留。
- trap 检测沿用动态初始修正长度 lc（目标前缀长度减去 BGP 前缀长度，差值非正或未匹配时回退为 8）、规范父网合并、失败时步长减半以及 /0 边界终止。
- 活跃性扫描直接输出满足阈值的集合，不再经过旧提取器“至少 10 个响应”的二次筛选，使小地址空间的阈值语义保持一致。
- 本轮复用 2026-11-03 的四协议最新快照，不重新运行模型；输入与 trap 输出均执行最短覆盖筛选，不合并未复验的相邻兄弟前缀。
- 只有四协议全部成功后才统一发布并上传，任一阶段失败都不会发布不完整的结果。

运行标识：frp-refresh-20261106T122801Z
<!-- GUNGNIR_UPDATE_NOTES_END -->

## 引用

如果这些工作对您的研究有帮助，欢迎引用。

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
