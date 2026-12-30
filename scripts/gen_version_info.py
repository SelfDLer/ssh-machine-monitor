"""Generate a PyInstaller Windows VSVersionInfo metadata file."""
import argparse
from pathlib import Path
import re


def parse_version_tuple(version_str):
    nums = [int(x) for x in re.findall(r"\d+", str(version_str or "0.0.0"))]
    while len(nums) < 4:
        nums.append(0)
    return tuple(nums[:4])


def render_version_info(version_str, filename):
    ver_tuple = parse_version_tuple(version_str)
    file_ver_str = ".".join(str(x) for x in ver_tuple)
    prod_ver_str = str(version_str).strip() or "0.0.0"
    return (
        "VSVersionInfo(\n"
        "  ffi=FixedFileInfo(\n"
        f"    filevers={ver_tuple},\n"
        f"    prodvers={ver_tuple},\n"
        "    mask=0x3f,\n"
        "    flags=0x0,\n"
        "    OS=0x40004,\n"
        "    fileType=0x1,\n"
        "    subtype=0x0,\n"
        "    date=(0, 0)\n"
        "  ),\n"
        "  kids=[\n"
        "    StringFileInfo([\n"
        "      StringTable(\n"
        "        '040904B0',\n"
        "        [\n"
        "          StringStruct('CompanyName', 'Ascend Machine Monitor'),\n"
        "          StringStruct('FileDescription', 'Ascend Machine Monitor (SSH & NPU Monitor)'),\n"
        f"          StringStruct('FileVersion', '{file_ver_str}'),\n"
        "          StringStruct('InternalName', 'MachineMonitor'),\n"
        f"          StringStruct('OriginalFilename', '{filename}'),\n"
        "          StringStruct('ProductName', 'Ascend Machine Monitor'),\n"
        f"          StringStruct('ProductVersion', '{prod_ver_str}'),\n"
        "        ]\n"
        "      )\n"
        "    ]),\n"
        "    VarFileInfo([VarStruct('Translation', [1033, 1200])])\n"
        "  ]\n"
        ")\n"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--filename", default="")
    args = parser.parse_args()
    filename = args.filename or f"MachineMonitor-v{args.version}.exe"
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_version_info(args.version, filename), encoding="utf-8")


if __name__ == "__main__":
    main()
