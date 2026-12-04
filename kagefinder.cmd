@echo off
setlocal
rem KageFinder baslaticisi (Windows). Kullanim: kagefinder start
rem
rem Docker Desktop kuruluysa ek ayar gerekmez. Docker bir WSL dagitiminin icinde
rem calisiyorsa bu dosyanin yanina kagefinder.local.cmd adinda bir dosya koyun:
rem     set "KAGEFINDER_WSL=Ubuntu"
rem Bu dosya kisisel ayardir; depoya eklenmez.

set "KF_DIR=%~dp0"
if "%KF_DIR:~-1%"=="\" set "KF_DIR=%KF_DIR:~0,-1%"
if exist "%KF_DIR%\kagefinder.local.cmd" call "%KF_DIR%\kagefinder.local.cmd"
set "KF_SRC=.local/share/kagefinder/src"
set "KF_CMD=%~1"
if "%KF_CMD%"=="" goto help
for %%C in (start stop restart status logs open update __port) do if /i "%KF_CMD%"=="%%C" goto %%C
echo Bilinmeyen komut / Unknown command: %KF_CMD%
exit /b 2

:help
echo kagefinder start    Derler, baslatir ve tarayicida acar / build, start and open
echo kagefinder stop     Verileri koruyarak durdurur         / stop, keep data
echo kagefinder restart  Yeniden baslatir                    / restart
echo kagefinder status   Servis durumunu gosterir            / show service state
echo kagefinder logs     Son 100 log satirini gosterir       / last 100 log lines
echo kagefinder open     Paneli tarayicida acar              / open the panel
echo kagefinder update   Depodan gunceller ve baslatir       / pull and restart
exit /b 0

:update
if not exist "%KF_DIR%\.git" (
  echo Bu klasor bir git kopyasi degil; guncelleme icin depoyu "git clone" ile indirin. 1>&2
  echo This folder is not a git clone; clone the repository to use update. 1>&2
  exit /b 1
)
git -C "%KF_DIR%" pull --ff-only
if errorlevel 1 exit /b 1
goto start

:start
call :sync
if errorlevel 1 goto failed
call :kf start
if errorlevel 1 goto failed
goto open

:stop
call :kf stop
exit /b %errorlevel%

:restart
call :kf restart
exit /b %errorlevel%

:status
call :kf status
exit /b %errorlevel%

:logs
call :kf logs
exit /b %errorlevel%

:__port
call :kf port
exit /b %errorlevel%

:open
set "KF_ENDPOINT="
for /f "usebackq tokens=*" %%P in (`call "%~f0" __port 2^>nul`) do set "KF_ENDPOINT=%%P"
powershell.exe -NoProfile -Command "if ($env:KF_ENDPOINT -notmatch '^127\.0\.0\.1:[0-9]+$') { Write-Error 'Panel portu bulunamadi. kagefinder status ile kontrol edin. / Panel port not found.'; exit 1 }; $url='http://'+$env:KF_ENDPOINT; for($i=0;$i -lt 40;$i++){try{$r=Invoke-WebRequest -UseBasicParsing -Uri ($url+'/healthz') -TimeoutSec 2 -ErrorAction Stop;if($r.Content.Trim() -eq 'kagefinder'){Write-Output $url;Start-Process $url;exit 0}}catch{};Start-Sleep -Milliseconds 500};Write-Error 'Panel yanit vermedi. kagefinder logs ile ayrintilari inceleyin. / Panel did not answer.';exit 1"
exit /b %errorlevel%

:failed
echo Panel baslatilamadi. Yukaridaki Docker hata mesajini kontrol edin. 1>&2
echo The panel could not be started. Check the Docker error above. 1>&2
exit /b 1

rem ---- Compose komutlari ----
:kf
if defined KAGEFINDER_WSL goto kf_wsl
set "KF_DC=docker compose --project-name kagefinder --project-directory "%KF_DIR%" --file "%KF_DIR%\compose.yaml""
if /i "%~1"=="start" (
  set "KAGEFINDER_COMMIT="
  for /f "usebackq tokens=*" %%H in (`git -C "%KF_DIR%" rev-parse HEAD 2^>nul`) do set "KAGEFINDER_COMMIT=%%H"
  %KF_DC% build
  if errorlevel 1 exit /b 1
  %KF_DC% up -d
  exit /b
)
if /i "%~1"=="stop" %KF_DC% stop & exit /b
if /i "%~1"=="restart" %KF_DC% restart & exit /b
if /i "%~1"=="status" %KF_DC% ps -a & exit /b
if /i "%~1"=="logs" %KF_DC% logs --tail 100 & exit /b
if /i "%~1"=="port" %KF_DC% port kagefinder 8080 & exit /b
exit /b 2

:kf_wsl
set "KF_COMMIT="
for /f "usebackq tokens=*" %%H in (`git -C "%KF_DIR%" rev-parse HEAD 2^>nul`) do set "KF_COMMIT=%%H"
wsl.exe -d %KAGEFINDER_WSL% --cd ~ --exec env "KAGEFINDER_LEGACY=%KAGEFINDER_LEGACY%" "KAGEFINDER_COMMIT=%KF_COMMIT%" sh %KF_SRC%/scripts/kf.sh %KF_SRC% %~1
exit /b %errorlevel%

rem ---- Kaynaklari WSL dagitimina aktarma ----
rem Proje klasorleri tek pakette standart girdiyle aktarilir; boylece Windows
rem yolunun WSL icinde gorunmesi gerekmez ve eski dosyalar geride kalmaz.
:sync
if not defined KAGEFINDER_WSL exit /b 0
set "KF_TAR=%TEMP%\kagefinder-%RANDOM%-%RANDOM%-%RANDOM%.tar"
if exist "%KF_TAR%" exit /b 1
tar.exe -cf "%KF_TAR%" -C "%KF_DIR%" go.mod VERSION Dockerfile compose.yaml .dockerignore cmd internal web scripts
if errorlevel 1 goto sync_pack_error
wsl.exe -d %KAGEFINDER_WSL% --cd ~ --exec sh -ec "b=.local/share/kagefinder; mkdir -p $b; rm -rf $b/incoming; mkdir $b/incoming; tar -xf - -C $b/incoming; rm -rf $b/previous; if test -d $b/src; then mv $b/src $b/previous; fi; mv $b/incoming $b/src" < "%KF_TAR%"
set "KF_SYNC=%errorlevel%"
del /q "%KF_TAR%"
if not "%KF_SYNC%"=="0" echo WSL aktarimi tamamlanamadi; Docker baslatilmadi. / WSL transfer failed. 1>&2
exit /b %KF_SYNC%

:sync_pack_error
if exist "%KF_TAR%" del /q "%KF_TAR%"
echo Proje dosyalari paketlenemedi. / Project files could not be packed. 1>&2
exit /b 1
