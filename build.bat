@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo ============================================
echo  QQ 聊天记录导出工具 - 编译脚本
echo ============================================
echo.

python --version >nul 2>&1
if errorlevel 1 (
    echo [错误] 没有找到 Python，请先安装 Python 3.10+ 并加入 PATH。
    pause
    exit /b 1
)

echo [1/2] 安装依赖…
python -m pip install -r requirements.txt

echo [2/2] 编译单文件 exe…
cd src
python -m PyInstaller --onefile --noconfirm --clean --name "QQ聊天记录导出工具" ^
  --add-binary "tools/silk_v3_decoder.exe;tools" ^
  --add-binary "tools/lame.exe;tools" ^
  --hidden-import numpy --hidden-import sqlcipher3 qq_export.py

if errorlevel 1 (
    echo [错误] 编译失败。
    pause
    exit /b 1
)

echo.
echo [完成] exe 在 src\dist\QQ聊天记录导出工具.exe
echo         把 exe 和使用说明.txt 一起发给别人即可。
pause
