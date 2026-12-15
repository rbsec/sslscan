LFLAGS=/nologo /dynamicbase /highentropyva /nxcompat /opt:ref /subsystem:console /ltcg
CFLAGS=/nologo /GL /GS /Gs0 /Gw /MT /Ox -DVERSION="\"1.9.8 Windows 64-bit (VS)\""

all: sslscan.exe

sslscan.obj: sslscan.c
	cl.exe $(CFLAGS) /I $(OPENSSL_PATH)/include /c sslscan.c

pqc.obj: pqc.c
	cl.exe $(CFLAGS) /c pqc.c

json.obj: json.c
	cl.exe $(CFLAGS) /c json.c

export.obj: export.c
	cl.exe $(CFLAGS) /c export.c

targets.obj: targets.c
	cl.exe $(CFLAGS) /c targets.c

baseline.obj: baseline.c
	cl.exe $(CFLAGS) /c baseline.c

summary.obj: summary.c
	cl.exe $(CFLAGS) /c summary.c

report.obj: report.c
	cl.exe $(CFLAGS) /c report.c

fixes.obj: fixes.c
	cl.exe $(CFLAGS) /c fixes.c

workers.obj: workers.c
	cl.exe $(CFLAGS) /c workers.c

sslscan.exe: sslscan.obj pqc.obj json.obj export.obj targets.obj workers.obj baseline.obj summary.obj report.obj fixes.obj
	link.exe $(LFLAGS) /out:sslscan.exe sslscan.obj pqc.obj json.obj export.obj targets.obj workers.obj baseline.obj summary.obj report.obj fixes.obj $(OPENSSL_PATH)/out32/libeay32.lib $(OPENSSL_PATH)/out32/ssleay32.lib advapi32.lib gdi32.lib user32.lib ws2_32.lib

clean:
	del sslscan.obj pqc.obj json.obj export.obj targets.obj workers.obj baseline.obj summary.obj report.obj fixes.obj sslscan.exe

rebuild: clean all
