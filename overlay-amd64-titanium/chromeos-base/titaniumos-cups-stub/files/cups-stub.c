/*
 * Copyright (c) 2026 Andrew D. Paolucci
 * Distributed under the terms of the Apache-2.0 License.
 *
 * Minimal fail-closed libcups.so.2 ABI stub for TitaniumOS.
 * Satisfies prebuilt chromeos-chrome DT_NEEDED: libcups.so.2 while keeping
 * net-print/cups masked and printing disabled via managed policy.
 */

#define EXPORT __attribute__((visibility("default")))

#define STUB_VOID(name)                                                                                                \
    EXPORT void name(void) {}

#define STUB_ZERO(name)                                                                                                \
    EXPORT long name(void) {                                                                                           \
        return 0;                                                                                                      \
    }

#define STUB_IPP_ERR(name)                                                                                             \
    EXPORT int name(void) {                                                                                            \
        return 0x0500;                                                                                                 \
    }

#define STUB_HTTP_ERR(name)                                                                                            \
    EXPORT int name(void) {                                                                                            \
        return 400;                                                                                                    \
    }

#define STUB_STR(name, val)                                                                                            \
    EXPORT const char *name(void) {                                                                                    \
        return (val);                                                                                                  \
    }

/* cups* (21) */
STUB_IPP_ERR(cupsCancelJob2)
STUB_ZERO(cupsCheckDestSupported)
STUB_ZERO(cupsCopyDest)
STUB_ZERO(cupsCopyDestInfo)
STUB_ZERO(cupsDoRequest)
STUB_ZERO(cupsEnumDests)
STUB_ZERO(cupsFindDestDefault)
STUB_ZERO(cupsFindDestSupported)
STUB_VOID(cupsFreeDestInfo)
STUB_VOID(cupsFreeDests)
STUB_ZERO(cupsGetNamedDest)
STUB_ZERO(cupsGetOption)
STUB_ZERO(cupsGetResponse)
STUB_IPP_ERR(cupsLastError)
STUB_STR(cupsLastErrorString, "CUPS disabled in TitaniumOS")
STUB_ZERO(cupsLocalizeDestValue)
STUB_HTTP_ERR(cupsSendRequest)
STUB_STR(cupsServer, "")
STUB_STR(cupsUser, "")
STUB_STR(cupsUserAgent, "")
STUB_HTTP_ERR(cupsWriteRequestData)

/* http* (3) */
STUB_ZERO(httpAddrGetList)
STUB_VOID(httpClose)
STUB_ZERO(httpConnect2)

/* ipp* (34) */
STUB_ZERO(ippAddBoolean)
STUB_ZERO(ippAddCollection)
STUB_ZERO(ippAddCollections)
STUB_ZERO(ippAddInteger)
STUB_ZERO(ippAddIntegers)
STUB_ZERO(ippAddOctetString)
STUB_ZERO(ippAddRange)
STUB_ZERO(ippAddResolution)
STUB_ZERO(ippAddString)
STUB_ZERO(ippAddStrings)
STUB_ZERO(ippCopyAttribute)
STUB_VOID(ippDelete)
STUB_VOID(ippDeleteAttribute)
STUB_ZERO(ippEnumValue)
STUB_STR(ippErrorString, "IPP disabled in TitaniumOS")
STUB_ZERO(ippFindAttribute)
STUB_ZERO(ippFirstAttribute)
STUB_ZERO(ippGetBoolean)
STUB_ZERO(ippGetCollection)
STUB_ZERO(ippGetCount)
STUB_ZERO(ippGetGroupTag)
STUB_ZERO(ippGetInteger)
STUB_ZERO(ippGetName)
STUB_ZERO(ippGetRange)
STUB_ZERO(ippGetResolution)
STUB_IPP_ERR(ippGetStatusCode)
STUB_ZERO(ippGetString)
STUB_ZERO(ippGetValueTag)
STUB_ZERO(ippNew)
STUB_ZERO(ippNewRequest)
STUB_ZERO(ippNextAttribute)
STUB_ZERO(ippPort)
STUB_ZERO(ippSetVersion)
STUB_ZERO(ippValidateAttributes)
