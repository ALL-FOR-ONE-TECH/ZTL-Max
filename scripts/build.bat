@echo off
REM ZTL Windows Build Script
REM Run from Visual Studio Developer Command Prompt for best results

setlocal enabledelayedexpansion

echo.
echo ======================================================================
echo                    ZTL Windows Build Script
echo ======================================================================
echo.

set BUILD_DIR=target\release-builds

REM Create output directory
if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"

REM Check for argument
if "%1"=="" goto usage
if "%1"=="x64" goto build_x64
if "%1"=="x86" goto build_x86
if "%1"=="arm64" goto build_arm64
if "%1"=="all" goto build_all
if "%1"=="install" goto install_targets
if "%1"=="clean" goto clean
goto usage

:build_x64
echo [BUILD] Windows x86_64...
rustup target add x86_64-pc-windows-msvc >nul 2>&1
cargo build --release --target x86_64-pc-windows-msvc
if exist target\x86_64-pc-windows-msvc\release\ztl.exe (
    copy /Y target\x86_64-pc-windows-msvc\release\ztl.exe "%BUILD_DIR%\ztl-windows-x64.exe" >nul
    echo [OK] ztl-windows-x64.exe
) else (
    echo [ERROR] Build failed for x64
)
goto end

:build_x86
echo [BUILD] Windows i686 (32-bit)...
rustup target add i686-pc-windows-msvc >nul 2>&1
cargo build --release --target i686-pc-windows-msvc
if exist target\i686-pc-windows-msvc\release\ztl.exe (
    copy /Y target\i686-pc-windows-msvc\release\ztl.exe "%BUILD_DIR%\ztl-windows-x86.exe" >nul
    echo [OK] ztl-windows-x86.exe
) else (
    echo [ERROR] Build failed for x86
)
goto end

:build_arm64
echo [BUILD] Windows ARM64...
rustup target add aarch64-pc-windows-msvc >nul 2>&1
cargo build --release --target aarch64-pc-windows-msvc
if exist target\aarch64-pc-windows-msvc\release\ztl.exe (
    copy /Y target\aarch64-pc-windows-msvc\release\ztl.exe "%BUILD_DIR%\ztl-windows-arm64.exe" >nul
    echo [OK] ztl-windows-arm64.exe
) else (
    echo [ERROR] Build failed for ARM64
)
goto end

:build_all
call :build_x64
call :build_x86
call :build_arm64
goto end

:install_targets
echo [INSTALL] Installing all Windows targets...
rustup target add x86_64-pc-windows-msvc
rustup target add x86_64-pc-windows-gnu
rustup target add i686-pc-windows-msvc
rustup target add i686-pc-windows-gnu
rustup target add aarch64-pc-windows-msvc
echo [OK] All targets installed!
goto end

:clean
echo [CLEAN] Cleaning build artifacts...
cargo clean
if exist "%BUILD_DIR%" rmdir /s /q "%BUILD_DIR%"
echo [OK] Clean complete!
goto end

:usage
echo Usage: build.bat [command]
echo.
echo Commands:
echo   x64      Build Windows 64-bit (x86_64)
echo   x86      Build Windows 32-bit (i686)
echo   arm64    Build Windows ARM64
echo   all      Build all Windows targets
echo   install  Install all Rust targets
echo   clean    Clean build artifacts
echo.
goto end

:end
echo.
echo Built files in %BUILD_DIR%:
if exist "%BUILD_DIR%" dir /b "%BUILD_DIR%"
echo.
endlocal
