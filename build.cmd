@echo off
rem Builds VelvetRope and its installer.  Output: dist\VelvetRope_Setup.exe
rem Needs: Rust (x86_64-pc-windows-gnu) and llvm-mingw on PATH (for windres + clang).
setlocal
cd /d "%~dp0"

echo == Unit tests
set VR_NO_MANIFEST=1
cargo test --quiet || exit /b 1
set VR_NO_MANIFEST=

echo == App
cargo build --release || exit /b 1

echo == Installer
pushd setup
cargo build --release || (popd & exit /b 1)
popd

copy /Y setup\target\release\VelvetRope_Setup.exe dist\VelvetRope_Setup.exe >nul || exit /b 1
echo.
echo Done: dist\VelvetRope_Setup.exe
