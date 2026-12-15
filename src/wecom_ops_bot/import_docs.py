"""历史问题排查文档导入工具（支持单文件与目录批量导入）。

功能：
1. 读取外部或存量的 .md / .txt / .docx 排查报告
2. 自动提取合法的只读排查命令（经 readonly_ssh 白名单校验 + 脱敏泛化），沉淀进 sop_checklist.md
3. 外部文档按查重策略（auto / append / new）落库持久化到 HISTORY_KB_DIR 并刷新知识库索引
4. 若源文档原本就在 HISTORY_KB_DIR 内，原地完成命令提炼与索引刷新，不产生重复副本
"""

from __future__ import annotations

import argparse
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from wecom_ops_bot.config import AppConfig
from wecom_ops_bot.kb_manager import HistoryKBManager, _read_docx, _read_text, _sanitize_filename, extract_modules
from wecom_ops_bot.sop_manager import SOPManager

ImportMode = Literal["auto", "append", "new"]


@dataclass
class ImportItemResult:
    source: Path
    status: str  # "imported_new" | "appended" | "indexed_in_place" | "skipped"
    target_path: Path | None = None
    modules: list[str] = field(default_factory=list)
    extracted_commands: list[str] = field(default_factory=list)
    note: str = ""


def _is_inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _read_any_doc(path: Path) -> str:
    if path.suffix.lower() == ".docx":
        return _read_docx(path)
    return _read_text(path)


def import_documents(
    source_path: Path,
    kb: HistoryKBManager,
    sop: SOPManager,
    mode: ImportMode = "auto",
) -> list[ImportItemResult]:
    """导入单个文档或递归导入目录下的所有 .md / .txt / .docx 排查文档。"""
    src = Path(source_path)
    if not src.exists():
        raise FileNotFoundError(f"导入路径不存在：{src}")

    if src.is_file():
        files = [src]
    else:
        files = [
            p
            for p in sorted(src.rglob("*"))
            if p.is_file()
            and not p.name.startswith("~$")
            and p.suffix.lower() in HistoryKBManager.SUPPORTED_SUFFIXES
        ]

    kb.reload()
    results: list[ImportItemResult] = []

    for file_path in files:
        if file_path.suffix.lower() not in HistoryKBManager.SUPPORTED_SUFFIXES:
            results.append(ImportItemResult(source=file_path, status="skipped", note="不支持的文件格式"))
            continue

        try:
            content = _read_any_doc(file_path).strip()
        except Exception as exc:
            results.append(ImportItemResult(source=file_path, status="skipped", note=f"读取失败: {exc}"))
            continue

        if not content:
            results.append(ImportItemResult(source=file_path, status="skipped", note="文件内容为空"))
            continue

        # 标题优先取父目录名（若在多文件目录下），否则取去后缀文件名
        title = file_path.stem
        if not src.is_file() and file_path.parent != src:
            title = file_path.parent.name
        modules = extract_modules(f"{title}\n{content}")

        # 1. 自动提炼合法只读排查命令并合并到 sop_checklist.md
        new_cmds = sop.extract_and_merge_from_text(
            text=content,
            modules=modules,
            problem=title,
        )

        # 2. 落库持久化（若原本就在 HISTORY_KB_DIR 内则原地索引不重复拷贝）
        if _is_inside(file_path, kb.root_dir):
            results.append(
                ImportItemResult(
                    source=file_path,
                    status="indexed_in_place",
                    target_path=file_path,
                    modules=modules,
                    extracted_commands=new_cmds,
                    note="已在知识库目录内，仅提炼命令并刷新索引",
                )
            )
            continue

        # 外部文档：根据 mode 执行查重追加或新建落库
        similar = kb.find_similar_doc(title=title, content=content, modules=modules)
        if similar is not None and mode in {"auto", "append"}:
            sim_doc, sim_score = similar
            saved = kb.append_to_doc(target_path=sim_doc.path, markdown_content=content)
            results.append(
                ImportItemResult(
                    source=file_path,
                    status="appended",
                    target_path=saved,
                    modules=modules,
                    extracted_commands=new_cmds,
                    note=f"命中相似文档《{sim_doc.title}》(匹配度 {int(sim_score*100)}%)，已追加归档",
                )
            )
            continue

        # 新建落库：.docx 原样拷贝保留格式，.md/.txt 统一 UTF-8 归档
        if file_path.suffix.lower() == ".docx":
            safe_title = _sanitize_filename(title)
            folder = kb.root_dir / safe_title
            folder.mkdir(parents=True, exist_ok=True)
            target = folder / file_path.name
            counter = 1
            while target.exists():
                target = folder / f"{file_path.stem}_{counter}{file_path.suffix}"
                counter += 1
            shutil.copy2(file_path, target)
            kb.reload()
        else:
            target = kb.archive_report(problem_title=title, markdown_content=content)

        results.append(
            ImportItemResult(
                source=file_path,
                status="imported_new",
                target_path=target,
                modules=modules,
                extracted_commands=new_cmds,
                note="已新建落库并刷新索引",
            )
        )

    kb.reload()
    return results


def format_import_summary(results: list[ImportItemResult]) -> str:
    if not results:
        return "未找到可导入的 `.md` / `.txt` / `.docx` 排查文档。"

    imported_new = sum(1 for r in results if r.status == "imported_new")
    appended = sum(1 for r in results if r.status == "appended")
    in_place = sum(1 for r in results if r.status == "indexed_in_place")
    skipped = sum(1 for r in results if r.status == "skipped")
    all_cmds: list[str] = []
    for r in results:
        all_cmds.extend(r.extracted_commands)

    lines = [
        "### 📥 历史排查文档导入与命令提炼完成",
        f"- **扫描文档**：{len(results)} 份（新建落库 `{imported_new}` / 查重追加 `{appended}` / 原地提炼 `{in_place}` / 跳过 `{skipped}`）",
        f"- **新沉淀只读命令**：`{len(all_cmds)}` 条（已自动脱敏并写入 `sop_checklist.md`）",
        "",
        "| 文档 | 处理结果 | 识别模块 | 新增SOP命令 |",
        "| :--- | :--- | :--- | :---: |",
    ]
    for r in results[:20]:
        mods = ", ".join(r.modules[:3]) or "-"
        lines.append(f"| `{r.source.name}` | {r.note or r.status} | {mods} | {len(r.extracted_commands)} |")

    if all_cmds:
        lines.append("\n**本次新提炼的共性只读命令：**")
        for c in all_cmds[:15]:
            lines.append(f"- `{c}`")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="导入历史排查文档（自动提取只读命令并落库持久化）")
    parser.add_argument(
        "path",
        nargs="?",
        default="",
        help="要导入的单个文件或文件夹路径；留空则扫描当前 HISTORY_KB_DIR 提炼存量文档命令",
    )
    parser.add_argument(
        "--mode",
        choices=["auto", "append", "new"],
        default="auto",
        help="外部文档落库策略：auto(相似则追加，否则新建) / append / new",
    )
    args = parser.parse_args()

    project_root = Path(__file__).resolve().parents[2]
    config = AppConfig.from_env(project_root / ".env" if (project_root / ".env").exists() else None)
    kb = HistoryKBManager(config.history_kb_dir)
    sop = SOPManager(project_root / "sop_checklist.md")

    target = Path(args.path) if args.path else config.history_kb_dir
    results = import_documents(source_path=target, kb=kb, sop=sop, mode=args.mode)
    print(format_import_summary(results))


if __name__ == "__main__":
    main()
