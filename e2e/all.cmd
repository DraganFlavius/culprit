@echo off
rem Windows: builds the image and runs every end-to-end test in Docker Desktop.
rem Results: target\e2e\run.log
cd /d "%~dp0.."
if not exist target mkdir target
echo Building the image, about 5 minutes. Log: target\image.log
docker build --progress=plain -t culprit:e2e . > target\image.log 2>&1 || goto failed
docker save culprit:e2e -o agent-image.tar || goto failed
docker rm -f culprit-e2e >nul 2>&1
docker run --rm --name culprit-e2e --privileged --pid=host --cgroupns=host -v "%cd%:/src" ubuntu:24.04 /src/e2e/all.sh || goto failed
echo ALL PASSED
pause
exit /b 0
:failed
echo FAILED
pause
exit /b 1
