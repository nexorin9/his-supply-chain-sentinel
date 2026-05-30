# HIS Supply Chain Sentinel

医院软件供应链依赖扫描器：检测 HIS/临床系统引入的开源组件是否携带恶意代码或已知 CVE，结合中国医院场景的厂商交付链路特征，提供供应链安全审计报告。

## 目标岗位

信息科

## 触发场景

- 等保评测前核查
- 等级评审举证
- HIS 续约谈判
- 季度巡检

## 核心模块

- **M1**: 文件系统扫描引擎 - 递归发现 DLL、jar、npm 包文件路径
- **M2**: CVE 匹配引擎 - 调用 OSV API 批量查询 CVE
- **M3**: 报告生成器 - JSON/HTML 双格式输出
- **M4**: SBOM 辅助生成器 - CycloneDX 格式 SBOM 草稿
- **M5**: 合同条款生成器 - 供应链安全要求合同附件草稿
- **M6**: REST API + Typer CLI - 双入口
- **M7**: Dockerfile 部署 - 一键容器化部署

## 最小数据契约

```
输入: scan_target(HIS目录或manifest JSON) + CVE源配置
输出: report_json + report_html + sbom_draft + contract_attachment
```

## 输出闭环

信息科触发扫描 → 提取第三方组件指纹 → 匹配 CVE 数据库 → 生成报告 + SBOM 草稿 + 合同条款建议 → 导出 HTML/JSON

## 安装

```bash
pip install -r requirements.txt
```

## 使用

### CLI 扫描

```bash
python -m his_supply_chain_sentinel scan --path ./data/sample_his_dir --format html --output scan_result.html
```

### API 服务

```bash
uvicorn src.api:app --host 127.0.0.1 --port 8000
```

### 生成 SBOM

```bash
python -m his_supply_chain_sentinel sbom --template --output sbom_draft.json
```

### SBOM 向导

SBOM 向导帮助信息科向 HIS 厂商索取正式 SBOM 时使用：

1. **获取空白模板**：
   ```bash
   python -m his_supply_chain_sentinel sbom --template --output sbom_blank.json
   ```

2. **填充模板**：参考 `sbom_blank_template.json` 中的注释说明，填写各组件信息

3. **从 CSV/Excel 导入**：若 HIS 厂商提供组件清单（CSV 或 Excel 格式），可使用以下方式转换：
   - 首先使用 `--manifest` 参数导入组件清单
   - 然后使用 `--output-sbom` 生成 SBOM 格式

4. **生成正式 SBOM 草稿**：
   ```bash
   python -m his_supply_chain_sentinel sbom --manifest data/vendor_components.json --output sbom_draft.json
   ```

5. **模板文件说明**：
   - `sbom_blank_template.json`：空白模板，供手动填写
   - `sbom_template.json`：示例模板，含示例组件

### 生成合同条款

```bash
python -m his_supply_chain_sentinel contract --scan-id <id>
```

## 验收故事

**场景**: 某三甲医院信息科张工在等级评审前需要对 HIS 系统进行供应链安全审查。

**触发**: 评审前两周，张工收到通知需要对系统第三方组件进行 CVE 核查。

**执行**: 使用本工具对 HIS 安装目录进行扫描，10 分钟内生成包含 47 个第三方组件的清单，发现 3 个高危 CVE。

**输出**: 生成 HTML 报告直接给科主任汇报，SBOM 草稿用于向 HIS 厂商索取正式 SBOM，合同条款附件直接粘贴到采购合同。

---

## 支持作者

如果您觉得这个项目对您有帮助，欢迎打赏支持！
Wechat:gdgdmp
![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| 币种 | 地址 |
|------|------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |