/*
 * Userspace ASan/UBSan + libFuzzer harness exercising all 58 exported functions in:
 *   overlay-amd64-titanium/chromeos-base/titaniumos-cups-stub/files/cups-stub.c
 */
#include <assert.h>
#include <stdint.h>
#include <string.h>

extern int cupsCancelJob2(void);
extern long cupsCheckDestSupported(void);
extern long cupsCopyDest(void);
extern long cupsCopyDestInfo(void);
extern long cupsDoRequest(void);
extern long cupsEnumDests(void);
extern long cupsFindDestDefault(void);
extern long cupsFindDestSupported(void);
extern void cupsFreeDestInfo(void);
extern void cupsFreeDests(void);
extern long cupsGetNamedDest(void);
extern long cupsGetOption(void);
extern long cupsGetResponse(void);
extern int cupsLastError(void);
extern const char *cupsLastErrorString(void);
extern long cupsLocalizeDestValue(void);
extern int cupsSendRequest(void);
extern const char *cupsServer(void);
extern const char *cupsUser(void);
extern const char *cupsUserAgent(void);
extern int cupsWriteRequestData(void);

extern long httpAddrGetList(void);
extern void httpClose(void);
extern long httpConnect2(void);

extern long ippAddBoolean(void);
extern long ippAddCollection(void);
extern long ippAddCollections(void);
extern long ippAddInteger(void);
extern long ippAddIntegers(void);
extern long ippAddOctetString(void);
extern long ippAddRange(void);
extern long ippAddResolution(void);
extern long ippAddString(void);
extern long ippAddStrings(void);
extern long ippCopyAttribute(void);
extern void ippDelete(void);
extern void ippDeleteAttribute(void);
extern long ippEnumValue(void);
extern const char *ippErrorString(void);
extern long ippFindAttribute(void);
extern long ippFirstAttribute(void);
extern long ippGetBoolean(void);
extern long ippGetCollection(void);
extern long ippGetCount(void);
extern long ippGetGroupTag(void);
extern long ippGetInteger(void);
extern long ippGetName(void);
extern long ippGetRange(void);
extern long ippGetResolution(void);
extern int ippGetStatusCode(void);
extern long ippGetString(void);
extern long ippGetValueTag(void);
extern long ippNew(void);
extern long ippNewRequest(void);
extern long ippNextAttribute(void);
extern long ippPort(void);
extern long ippSetVersion(void);
extern long ippValidateAttributes(void);

int titaniumos_fuzz_self_test(void) {
    assert(cupsCancelJob2() == 0x0500);
    assert(cupsLastError() == 0x0500);
    assert(ippGetStatusCode() == 0x0500);
    assert(cupsSendRequest() == 400);
    assert(cupsWriteRequestData() == 400);
    assert(strcmp(cupsLastErrorString(), "CUPS disabled in TitaniumOS") == 0);
    assert(strcmp(ippErrorString(), "IPP disabled in TitaniumOS") == 0);
    assert(strcmp(cupsServer(), "") == 0);
    assert(strcmp(cupsUser(), "") == 0);
    assert(strcmp(cupsUserAgent(), "") == 0);
    assert(cupsDoRequest() == 0);
    assert(httpConnect2() == 0);
    assert(ippNew() == 0);
    assert(ippNewRequest() == 0);
    cupsFreeDests();
    cupsFreeDestInfo();
    httpClose();
    ippDelete();
    ippDeleteAttribute();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    for (size_t i = 0; i < size; i++) {
        uint8_t op = data[i] % 58U;
        switch (op) {
            case 0: assert(cupsCancelJob2() == 0x0500); break;
            case 1: assert(cupsCheckDestSupported() == 0); break;
            case 2: assert(cupsCopyDest() == 0); break;
            case 3: assert(cupsCopyDestInfo() == 0); break;
            case 4: assert(cupsDoRequest() == 0); break;
            case 5: assert(cupsEnumDests() == 0); break;
            case 6: assert(cupsFindDestDefault() == 0); break;
            case 7: assert(cupsFindDestSupported() == 0); break;
            case 8: cupsFreeDestInfo(); break;
            case 9: cupsFreeDests(); break;
            case 10: assert(cupsGetNamedDest() == 0); break;
            case 11: assert(cupsGetOption() == 0); break;
            case 12: assert(cupsGetResponse() == 0); break;
            case 13: assert(cupsLastError() == 0x0500); break;
            case 14: assert(cupsLastErrorString() != NULL); break;
            case 15: assert(cupsLocalizeDestValue() == 0); break;
            case 16: assert(cupsSendRequest() == 400); break;
            case 17: assert(cupsServer() != NULL); break;
            case 18: assert(cupsUser() != NULL); break;
            case 19: assert(cupsUserAgent() != NULL); break;
            case 20: assert(cupsWriteRequestData() == 400); break;
            case 21: assert(httpAddrGetList() == 0); break;
            case 22: httpClose(); break;
            case 23: assert(httpConnect2() == 0); break;
            case 24: assert(ippAddBoolean() == 0); break;
            case 25: assert(ippAddCollection() == 0); break;
            case 26: assert(ippAddCollections() == 0); break;
            case 27: assert(ippAddInteger() == 0); break;
            case 28: assert(ippAddIntegers() == 0); break;
            case 29: assert(ippAddOctetString() == 0); break;
            case 30: assert(ippAddRange() == 0); break;
            case 31: assert(ippAddResolution() == 0); break;
            case 32: assert(ippAddString() == 0); break;
            case 33: assert(ippAddStrings() == 0); break;
            case 34: assert(ippCopyAttribute() == 0); break;
            case 35: ippDelete(); break;
            case 36: ippDeleteAttribute(); break;
            case 37: assert(ippEnumValue() == 0); break;
            case 38: assert(ippErrorString() != NULL); break;
            case 39: assert(ippFindAttribute() == 0); break;
            case 40: assert(ippFirstAttribute() == 0); break;
            case 41: assert(ippGetBoolean() == 0); break;
            case 42: assert(ippGetCollection() == 0); break;
            case 43: assert(ippGetCount() == 0); break;
            case 44: assert(ippGetGroupTag() == 0); break;
            case 45: assert(ippGetInteger() == 0); break;
            case 46: assert(ippGetName() == 0); break;
            case 47: assert(ippGetRange() == 0); break;
            case 48: assert(ippGetResolution() == 0); break;
            case 49: assert(ippGetStatusCode() == 0x0500); break;
            case 50: assert(ippGetString() == 0); break;
            case 51: assert(ippGetValueTag() == 0); break;
            case 52: assert(ippNew() == 0); break;
            case 53: assert(ippNewRequest() == 0); break;
            case 54: assert(ippNextAttribute() == 0); break;
            case 55: assert(ippPort() == 0); break;
            case 56: assert(ippSetVersion() == 0); break;
            case 57: assert(ippValidateAttributes() == 0); break;
        }
    }
    return 0;
}
