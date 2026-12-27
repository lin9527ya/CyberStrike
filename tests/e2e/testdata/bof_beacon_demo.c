/* Real-style BOF: Beacon Data/Format/Output APIs plus a KERNEL32$ import. */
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

#define DECLSPEC_IMPORT __declspec(dllimport)
#define WINAPI __stdcall
DECLSPEC_IMPORT void BeaconDataParse(datap *parser, char *buffer, int size);
DECLSPEC_IMPORT int BeaconDataInt(datap *parser);
DECLSPEC_IMPORT char *BeaconDataExtract(datap *parser, int *size);
DECLSPEC_IMPORT void BeaconPrintf(int type, char *fmt, ...);
DECLSPEC_IMPORT void BeaconOutput(int type, char *data, int len);
DECLSPEC_IMPORT void BeaconFormatAlloc(formatp *format, int maxsz);
DECLSPEC_IMPORT void BeaconFormatAppend(formatp *format, char *text, int len);
DECLSPEC_IMPORT void BeaconFormatPrintf(formatp *format, char *fmt, ...);
DECLSPEC_IMPORT char *BeaconFormatToString(formatp *format, int *size);
DECLSPEC_IMPORT void BeaconFormatFree(formatp *format);
DECLSPEC_IMPORT DWORD WINAPI KERNEL32$GetCurrentProcessId(void);

void go(char *args, int len) {
    datap parser;
    BeaconDataParse(&parser, args, len);
    char *name = BeaconDataExtract(&parser, 0);
    int value = BeaconDataInt(&parser);

    formatp fmt;
    BeaconFormatAlloc(&fmt, 256);
    BeaconFormatAppend(&fmt, "fmt:", 4);
    BeaconFormatPrintf(&fmt, "%d", value);
    int flen = 0;
    char *formatted = BeaconFormatToString(&fmt, &flen);

    DWORD pid = KERNEL32$GetCurrentProcessId();
    BeaconPrintf(0, "hello %s %d pid=%lu\n", name, value, pid);
    BeaconOutput(0, formatted, flen);
    BeaconOutput(0, "\nraw-output\n", 12);
    BeaconFormatFree(&fmt);
}
