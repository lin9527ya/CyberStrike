/* Real-style BOF: Beacon Data/Format/Value/Spawn/Output APIs plus KERNEL32$. */
typedef struct {
    char *original;
    char *buffer;
    int length;
    int size;
} datap;
typedef struct {
    char *original;
    char *buffer;
    int length;
    int size;
} formatp;
typedef unsigned long DWORD;
typedef int BOOL;

#define DECLSPEC_IMPORT __declspec(dllimport)
#define WINAPI __stdcall
DECLSPEC_IMPORT void BeaconDataParse(datap *parser, char *buffer, int size);
DECLSPEC_IMPORT int BeaconDataInt(datap *parser);
DECLSPEC_IMPORT short BeaconDataShort(datap *parser);
DECLSPEC_IMPORT int BeaconDataLength(datap *parser);
DECLSPEC_IMPORT char *BeaconDataExtract(datap *parser, int *size);
DECLSPEC_IMPORT void BeaconPrintf(int type, char *fmt, ...);
DECLSPEC_IMPORT void BeaconOutput(int type, char *data, int len);
DECLSPEC_IMPORT void BeaconFormatAlloc(formatp *format, int maxsz);
DECLSPEC_IMPORT void BeaconFormatAppend(formatp *format, char *text, int len);
DECLSPEC_IMPORT void BeaconFormatPrintf(formatp *format, char *fmt, ...);
DECLSPEC_IMPORT char *BeaconFormatToString(formatp *format, int *size);
DECLSPEC_IMPORT void BeaconFormatFree(formatp *format);
DECLSPEC_IMPORT void BeaconAddValue(char *key, void *value);
DECLSPEC_IMPORT void *BeaconGetValue(char *key);
DECLSPEC_IMPORT void BeaconRemoveValue(char *key);
DECLSPEC_IMPORT void BeaconGetSpawnTo(BOOL x86, char *buffer, int length);
DECLSPEC_IMPORT BOOL BeaconIsAdmin(void);
DECLSPEC_IMPORT void BeaconRevertToken(void);
DECLSPEC_IMPORT BOOL BeaconSpawnTemporaryProcess(BOOL x86, BOOL ignoreToken, void *si, void *pi);
DECLSPEC_IMPORT DWORD WINAPI KERNEL32$GetCurrentProcessId(void);

void go(char *args, int len) {
    datap parser;
    BeaconDataParse(&parser, args, len);
    char *name = BeaconDataExtract(&parser, 0);
    int value = BeaconDataInt(&parser);
    short small = BeaconDataShort(&parser);
    int remaining = BeaconDataLength(&parser);

    formatp fmt;
    BeaconFormatAlloc(&fmt, 256);
    BeaconFormatAppend(&fmt, "fmt:", 4);
    BeaconFormatPrintf(&fmt, "%d", value);
    int flen = 0;
    char *formatted = BeaconFormatToString(&fmt, &flen);

    int marker = 1000 + value;
    BeaconAddValue("demo-key", (void *)(long long)marker);
    void *got = BeaconGetValue("demo-key");
    BeaconRemoveValue("demo-key");
    int after = (int)(long long)BeaconGetValue("demo-key");

    char spawn[260];
    spawn[0] = 0;
    BeaconGetSpawnTo(0, spawn, 260);
    BOOL admin = BeaconIsAdmin();
    BeaconRevertToken();

    DWORD pid = KERNEL32$GetCurrentProcessId();
    BeaconPrintf(0, "hello %s %d pid=%lu\n", name, value, pid);
    BeaconOutput(0, formatted, flen);
    BeaconOutput(0, "\nraw-output\n", 12);
    BeaconPrintf(0, "short=%d rem=%d kv=%d gone=%d admin=%d spawn=%s\n",
                 (int)small, remaining, (int)(long long)got, after, (int)admin, spawn);
    BeaconFormatFree(&fmt);
}
