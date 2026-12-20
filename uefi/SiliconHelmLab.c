// SPDX-License-Identifier: GPL-3.0-or-later
// LAB ONLY. Never install this executable on physical hardware.
#include <Uefi.h>
#include <Protocol/HiiDatabase.h>
#include <Protocol/DevicePath.h>
#include <Protocol/HiiConfigAccess.h>
#include <Protocol/HiiConfigRouting.h>
#include <Protocol/ShellParameters.h>
#include <Library/UefiApplicationEntryPoint.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/HiiLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include "../../Universal/DriverSampleDxe/NVDataStruc.h"

STATIC EFI_GUID SampleGuid = DRIVER_SAMPLE_FORMSET_GUID;
STATIC EFI_GUID LabMarkerGuid = {0x60dacb02,0x27c1,0x4fa7,{0xab,0xe3,0x6f,0xfb,0xe8,0x3f,0x75,0x4b}};
STATIC CONST UINT8 LabMarker[] = {0x53,0x48,0x4c,0x41,0x42,0x34,0x36};

// Only the disposable lab's shell can establish its marker; the hardware
// application has no lab code. OVMF evidence is not AMI compatibility.
STATIC EFI_STATUS CheckMarker(VOID) {
  UINT8 Value[sizeof(LabMarker)];
  UINTN Size = sizeof(Value);
  EFI_STATUS Status = gRT->GetVariable(L"SiliconHelmLab", &LabMarkerGuid, NULL, &Size, Value);
  if (EFI_ERROR(Status) || Size != sizeof(Value) || CompareMem(Value, LabMarker, Size) != 0) return EFI_ACCESS_DENIED;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS ReadSample(EFI_HII_CONFIG_ROUTING_PROTOCOL *Routing,
                             EFI_DEVICE_PATH_PROTOCOL *DevicePath,
                             EFI_STRING Request, UINT8 *Value) {
  EFI_STRING Result = NULL, Current = NULL, Progress = NULL;
  DRIVER_SAMPLE_CONFIGURATION Data;
  UINTN Size = sizeof(Data);
  EFI_STATUS Status;
  ZeroMem(&Data, sizeof(Data));
  Status = Routing->ExtractConfig(Routing, Request, &Progress, &Result);
  if (EFI_ERROR(Status)) {
    Print(L"SH_LAB ExtractConfig failed: %r\r\n", Status);
    goto Exit;
  }
  if (Progress == NULL || *Progress != 0 || Result == NULL) {
    Status = EFI_COMPROMISED_DATA;
    Print(L"SH_LAB incomplete ExtractConfig response\r\n");
    goto Exit;
  }
  // ExtractConfig returns a MultiConfigAltResp. Select the CURRENT response
  // for the exact GUID/name/device path, never an ALTCFG default.
  Status = Routing->GetAltConfig(Routing, Result, &SampleGuid, L"MyIfrNVData",
                                 DevicePath, NULL, &Current);
  if (EFI_ERROR(Status) || Current == NULL) {
    if (!EFI_ERROR(Status)) Status = EFI_COMPROMISED_DATA;
    Print(L"SH_LAB GetAltConfig current response failed: %r\r\n", Status);
    goto Exit;
  }
  // Only a disposable fixture response, never physical firmware data.
  Print(L"SH_LAB current fixture response: %s\r\n", Current);
  Progress = NULL;
  Status = Routing->ConfigToBlock(Routing, Current, (UINT8 *)&Data, &Size, &Progress);
  if (EFI_ERROR(Status)) {
    Print(L"SH_LAB ConfigToBlock failed: %r\r\n", Status);
    goto Exit;
  }
  // ConfigToBlock returns the largest modified byte index, not byte count.
  if (Progress == NULL || *Progress != 0 ||
      Size != OFFSET_OF(DRIVER_SAMPLE_CONFIGURATION, HowOldAreYouInYears)) {
    Status = EFI_COMPROMISED_DATA;
    Print(L"SH_LAB unexpected decoded block index=%u\r\n", (UINT32)Size);
    goto Exit;
  }
  // Independently read the exact DriverSample variable. This test is
  // restricted to the disposable fixture and does not infer physical AMI
  // routing or Linux runtime visibility (this fixture has boot access).
  {
    DRIVER_SAMPLE_CONFIGURATION Stored;
    UINTN StoredSize = sizeof(Stored);
    UINT32 Attributes = 0;
    Status = gRT->GetVariable(L"MyIfrNVData", &SampleGuid, &Attributes, &StoredSize, &Stored);
    if (EFI_ERROR(Status) || StoredSize != sizeof(Stored) ||
        !(Attributes & EFI_VARIABLE_NON_VOLATILE) ||
        Stored.HowOldAreYouInYears != Data.HowOldAreYouInYears) {
      Print(L"SH_LAB independent fixture variable read disagrees\r\n");
      Status = EFI_COMPROMISED_DATA;
      goto Exit;
    }
    Print(L"SH_STORAGE_CORROBORATED value=%u\r\n", Stored.HowOldAreYouInYears);
  }
  *Value = Data.HowOldAreYouInYears;
Exit:
  if (Current != NULL) FreePool(Current);
  if (Result != NULL) FreePool(Result);
  return Status;
}

EFI_STATUS EFIAPI UefiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
  EFI_SHELL_PARAMETERS_PROTOCOL *Args = NULL;
  EFI_HII_DATABASE_PROTOCOL *Db = NULL;
  EFI_HII_CONFIG_ROUTING_PROTOCOL *Routing = NULL;
  EFI_HII_CONFIG_ACCESS_PROTOCOL *Access = NULL;
  EFI_HII_HANDLE *Handles = NULL;
  EFI_HANDLE Driver = NULL;
  EFI_DEVICE_PATH_PROTOCOL *DevicePath = NULL;
  EFI_STRING Header = NULL, Progress = NULL;
  CHAR16 Request[512], Response[544];
  EFI_IFR_TYPE_VALUE CallbackValue;
  EFI_BROWSER_ACTION_REQUEST ActionRequest = EFI_BROWSER_ACTION_REQUEST_NONE;
  EFI_STATUS Status = EFI_ABORTED;
  UINT8 Before = 0, After = 0, Expected = 0, Proposed = 0;
  BOOLEAN Verify = FALSE;
  Status = CheckMarker();
  if (EFI_ERROR(Status)) {
    Print(L"SH_LAB marker rejected: %r\r\n", Status);
    return Status;
  }
  Status = EFI_ABORTED;
  if (EFI_ERROR(gBS->HandleProtocol(ImageHandle, &gEfiShellParametersProtocolGuid, (VOID **)&Args)) ||
      Args == NULL || Args->Argc != 2) {
    Print(L"SH_LAB invalid arguments\r\n");
    return EFI_INVALID_PARAMETER;
  }
  if (StrCmp(Args->Argv[1], L"change") == 0) { Expected = 18; Proposed = 19; }
  else if (StrCmp(Args->Argv[1], L"restore") == 0) { Expected = 19; Proposed = 18; }
  else if (StrCmp(Args->Argv[1], L"verify") == 0) { Expected = 18; Verify = TRUE; }
  else if (StrCmp(Args->Argv[1], L"verify-changed") == 0) { Expected = 19; Verify = TRUE; }
  else {
    Print(L"SH_LAB unknown phase\r\n");
    return EFI_INVALID_PARAMETER;
  }
  if (EFI_ERROR(gBS->LocateProtocol(&gEfiHiiDatabaseProtocolGuid, NULL, (VOID **)&Db)) || Db == NULL ||
      EFI_ERROR(gBS->LocateProtocol(&gEfiHiiConfigRoutingProtocolGuid, NULL, (VOID **)&Routing)) || Routing == NULL) goto Done;
  Handles = HiiGetHiiHandles(&SampleGuid);
  if (Handles == NULL || Handles[0] == NULL || Handles[1] != NULL) goto Done;
  if (EFI_ERROR(Db->GetPackageListHandle(Db, Handles[0], &Driver)) || Driver == NULL ||
      EFI_ERROR(gBS->HandleProtocol(Driver, &gEfiHiiConfigAccessProtocolGuid, (VOID **)&Access)) ||
      Access == NULL || Access->Callback == NULL) goto Done;
  if (EFI_ERROR(gBS->HandleProtocol(Driver, &gEfiDevicePathProtocolGuid, (VOID **)&DevicePath)) ||
      DevicePath == NULL) goto Done;
  Header = HiiConstructConfigHdr(&SampleGuid, L"MyIfrNVData", Driver);
  if (Header == NULL || StrLen(Header) > 400) goto Done;
  UnicodeSPrint(Request, sizeof(Request), L"%s&OFFSET=%04x&WIDTH=0001", Header,
                (UINT32)OFFSET_OF(DRIVER_SAMPLE_CONFIGURATION, HowOldAreYouInYears));
  // Arrange: exact fixture identity and expected stored byte.
  Status = ReadSample(Routing, DevicePath, Request, &Before);
  if (EFI_ERROR(Status)) goto Done;
  if (Before != Expected) {
    Print(L"SH_LAB unexpected before=%u expected=%u\r\n", Before, Expected);
    Print(L"SH_EXPECTATION_REJECT_OK\r\n");
    Status = EFI_ABORTED;
    goto Done;
  }
  Status = EFI_ABORTED;
  Print(L"SH_EXTRACT_OK value=%u\r\n", Before);
  if (Verify) {
    Print(Expected == 19 ? L"SH_CHANGED_PERSISTENCE_OK\r\n" : L"SH_RESTORED_PERSISTENCE_OK\r\n");
    Status = EFI_SUCCESS;
    goto Done;
  }
  // Invoke a documented DriverSample callback only: standard default for
  // question 0x1240 returns 0. This is NOT a browser edit/submit lifecycle.
  ZeroMem(&CallbackValue, sizeof(CallbackValue));
  CallbackValue.u8 = 0xff;
  if (EFI_ERROR(Access->Callback(Access, EFI_BROWSER_ACTION_DEFAULT_STANDARD,
                                0x1240, EFI_IFR_TYPE_NUM_SIZE_8, &CallbackValue, &ActionRequest)) ||
      CallbackValue.u8 != 0 || ActionRequest != EFI_BROWSER_ACTION_REQUEST_NONE) goto Done;
  Print(L"SH_CALLBACK_OK\r\n");
  // Assert refusal of an unknown callback in this known fixture.
  if (Access->Callback(Access, EFI_BROWSER_ACTION_DEFAULT_STANDARD, 0xeeee,
                       EFI_IFR_TYPE_NUM_SIZE_8, &CallbackValue, &ActionRequest) != EFI_UNSUPPORTED) goto Done;
  Print(L"SH_CALLBACK_REJECT_OK\r\n");
  // Reject a request for an unknown store GUID; confirm it did not mutate
  // the original fixture. This is a routing rejection, not a promise that
  // every DriverSample field enforces IFR ranges inside RouteConfig.
  {
    EFI_GUID Unknown = {0x57e52934,0x34ad,0x4a93,{0x9b,0x70,0x47,0x66,0x88,0x5e,0x21,0x34}};
    EFI_STRING Wrong = HiiConstructConfigHdr(&Unknown, L"MyIfrNVData", Driver);
    EFI_STATUS Rejected;
    if (Wrong == NULL || StrLen(Wrong) > 400) {
      if (Wrong != NULL) FreePool(Wrong);
      goto Done;
    }
    UnicodeSPrint(Response, sizeof(Response), L"%s&OFFSET=%04x&WIDTH=0001&VALUE=%02x",
                  Wrong, (UINT32)OFFSET_OF(DRIVER_SAMPLE_CONFIGURATION, HowOldAreYouInYears),
                  (UINT32)Proposed);
    FreePool(Wrong);
    Progress = NULL;
    Rejected = Routing->RouteConfig(Routing, Response, &Progress);
    if (!EFI_ERROR(Rejected) || EFI_ERROR(ReadSample(Routing, DevicePath, Request, &After)) || After != Before) goto Done;
    Print(L"SH_ROUTE_REJECT_OK\r\n");
  }
  // Act: route one known fixture byte (not a raw EFI variable write).
  UnicodeSPrint(Response, sizeof(Response), L"%s&VALUE=%02x", Request, (UINT32)Proposed);
  Progress = NULL;
  Status = Routing->RouteConfig(Routing, Response, &Progress);
  if (EFI_ERROR(Status)) {
    Print(L"SH_LAB RouteConfig failed: %r\r\n", Status);
    goto Done;
  }
  Status = EFI_ABORTED;
  if (Progress == NULL || *Progress != 0) {
    Print(L"SH_LAB incomplete RouteConfig progress\r\n");
    goto Done;
  }
  // Assert immediate readback.
  if (EFI_ERROR(ReadSample(Routing, DevicePath, Request, &After)) || After != Proposed) goto Done;
  Print(L"SH_ROUTE_OK before=%u after=%u\r\n", Before, After);
  Status = EFI_SUCCESS;
Done:
  if (Header != NULL) FreePool(Header);
  if (Handles != NULL) FreePool(Handles);
  Print(L"SH_LAB_RESULT %r\r\n", Status);
  return Status;
}
