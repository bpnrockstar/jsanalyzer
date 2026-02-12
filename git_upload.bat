@echo off
cls
echo ============================================
echo   JSAnalyzer - Fresh GitHub Upload
echo ============================================
echo.

cd /d C:\Users\bipin\Music\jsanalyzer

echo [1/8] Cleaning test files and cache...
del /F /Q app.js 2>nul
del /F /Q test_ssrf_fix.py 2>nul
del /F /Q validate_implementation.py 2>nul
del /F /Q claude_integration.py 2>nul
del /F /Q cleanup_for_git.ps1 2>nul
del /F /Q push_to_github.ps1 2>nul
rmdir /S /Q test_fixed_output.json 2>nul
rmdir /S /Q poc_reports 2>nul
rmdir /S /Q reports 2>nul
for /d /r . %%d in (__pycache__) do @if exist "%%d" rmdir /s /q "%%d"
echo    ^> Cleanup complete
echo.

echo [2/8] Removing cached files from git...
git rm --cached -f app.js test_ssrf_fix.py validate_implementation.py claude_integration.py cleanup_for_git.ps1 push_to_github.ps1 2>nul
git rm --cached -rf test_fixed_output.json poc_reports reports __pycache__ 2>nul
echo    ^> Cache cleared
echo.

echo [3/8] Initializing fresh git repository...
git init
echo    ^> Git initialized
echo.

echo [4/8] Staging all project files...
git add .
echo    ^> Files staged
echo.

echo [5/8] Files to be committed:
git status --short
echo.

echo [6/8] Creating initial commit...
git commit -m "Initial commit: JSAnalyzer - Advanced JavaScript Security Scanner

Features:
- 46+ vulnerability detectors (XSS, SSRF, Prototype Pollution, etc.)
- Client-side false positive filtering for SSRF detection
- Network usage validation for URL construction patterns
- AI-powered validation with confidence scoring
- POC generation with context-aware payloads
- Comprehensive reporting (JSON, HTML, Markdown)

Recent improvements:
- Fixed SSRF detector false positives with React/browser code detection
- Added low-confidence warnings for ambiguous findings
- Enhanced .gitignore for cleaner repository"
echo    ^> Commit created
echo.

echo [7/8] Configuring GitHub remote...
git remote remove origin 2>nul
git remote add origin https://github.com/bpnrockstar/jsanalyzer.git
git branch -M main
echo    ^> Remote configured: https://github.com/bpnrockstar/jsanalyzer.git
echo.

echo [8/8] Pushing to GitHub...
echo    NOTE: You may need to authenticate with GitHub
echo.
git push -u origin main --force

echo.
echo ============================================
echo   Upload Complete!
echo ============================================
echo.
echo Repository: https://github.com/bpnrockstar/jsanalyzer
echo Branch: main
echo.
pause
