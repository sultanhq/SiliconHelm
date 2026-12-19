// SPDX-License-Identifier: GPL-3.0-or-later
// Hardware-facing application: inventory only. Never invoke vendor callbacks,
// ExtractConfig, RouteConfig, SetVariable, or boot-option manipulation.
#include <Uefi.h>
#include <Protocol/HiiDatabase.h>
#include <Protocol/HiiConfigAccess.h>
#include <Protocol/HiiConfigRouting.h>
#include <Library/UefiApplicationEntryPoint.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/BaseMemoryLib.h>

// HII package headers are four bytes, IFR opcode headers two bytes. Read
// packed lengths explicitly and never dereference an unaligned GUID.
STATIC BOOLEAN ReportFormSets(CONST EFI_HII_PACKAGE_LIST_HEADER *Package) {
  CONST UINT8 *Data = (CONST UINT8 *)Package;
  UINTN Total = Package->PackageLength, Pos = sizeof(*Package);
  while (Pos < Total) {
    UINTN Length, End, Op;
    if (Total - Pos < 4) return FALSE;
    Length = Data[Pos] | ((UINTN)Data[Pos + 1] << 8) | ((UINTN)Data[Pos + 2] << 16);
    if (Length < 4 || Length > Total - Pos) return FALSE;
    End = Pos + Length;
    if (Data[Pos + 3] == EFI_HII_PACKAGE_FORMS) {
      Op = Pos + 4;
      while (Op < End) {
        UINTN OpLength;
        if (End - Op < 2) return FALSE;
        OpLength = Data[Op + 1] & 0x7f;
        if (OpLength < 2 || OpLength > End - Op) return FALSE;
        if (Data[Op] == EFI_IFR_FORM_SET_OP) {
          EFI_GUID Guid;
          if (OpLength < 2 + sizeof(Guid)) return FALSE;
          CopyMem(&Guid, Data + Op + 2, sizeof(Guid));
          Print(L"FormSet %g in package %g\r\n", &Guid, &Package->PackageListGuid);
        }
        Op += OpLength;
      }
    }
    Pos = End;
  }
  return TRUE;
}

EFI_STATUS EFIAPI UefiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
  EFI_STATUS Status;
  EFI_HII_DATABASE_PROTOCOL *Db = NULL;
  EFI_HII_CONFIG_ROUTING_PROTOCOL *Routing = NULL;
  EFI_HII_HANDLE *Handles = NULL;
  UINTN Bytes = 0, Capacity, Count, I, Mapped = 0, AccessCount = 0;
  Print(L"SiliconHelm 0.4.8.1 | READ-ONLY UEFI inventory\r\n");
  Status = gBS->LocateProtocol(&gEfiHiiConfigRoutingProtocolGuid, NULL, (VOID **)&Routing);
  Print(L"ConfigRouting: %r\r\n", Status);
  Status = gBS->LocateProtocol(&gEfiHiiDatabaseProtocolGuid, NULL, (VOID **)&Db);
  if (EFI_ERROR(Status) || Db == NULL) return EFI_ERROR(Status) ? Status : EFI_NOT_FOUND;
  Status = Db->ListPackageLists(Db, EFI_HII_PACKAGE_TYPE_ALL, NULL, &Bytes, NULL);
  if (Status != EFI_BUFFER_TOO_SMALL || Bytes == 0 ||
      Bytes > 1024 * 1024 || Bytes % sizeof(EFI_HII_HANDLE) != 0) return EFI_COMPROMISED_DATA;
  Capacity = Bytes;
  Handles = AllocatePool(Capacity);
  if (Handles == NULL) return EFI_OUT_OF_RESOURCES;
  Status = Db->ListPackageLists(Db, EFI_HII_PACKAGE_TYPE_ALL, NULL, &Bytes, Handles);
  if (EFI_ERROR(Status) || Bytes > Capacity || Bytes % sizeof(EFI_HII_HANDLE) != 0) {
    FreePool(Handles);
    return EFI_ERROR(Status) ? Status : EFI_COMPROMISED_DATA;
  }
  Count = Bytes / sizeof(EFI_HII_HANDLE);
  for (I = 0; I < Count; ++I) {
    EFI_HANDLE Driver = NULL;
    EFI_HII_CONFIG_ACCESS_PROTOCOL *Access = NULL;
    EFI_HII_PACKAGE_LIST_HEADER *Package = NULL;
    UINTN Size = 0, PackageCapacity;
    Status = Db->GetPackageListHandle(Db, Handles[I], &Driver);
    if (!EFI_ERROR(Status) && Driver != NULL) {
      Mapped++;
      Status = gBS->HandleProtocol(Driver, &gEfiHiiConfigAccessProtocolGuid, (VOID **)&Access);
      if (!EFI_ERROR(Status) && Access != NULL) AccessCount++;
      else Access = NULL;
    }
    // Export only to identify the package-list GUID. Never print package data.
    Status = Db->ExportPackageLists(Db, Handles[I], &Size, NULL);
    if (Status == EFI_BUFFER_TOO_SMALL && Size >= sizeof(*Package) && Size <= 16 * 1024 * 1024) {
      PackageCapacity = Size;
      Package = AllocatePool(PackageCapacity);
      if (Package != NULL) {
        Status = Db->ExportPackageLists(Db, Handles[I], &Size, Package);
        if (!EFI_ERROR(Status) && Size <= PackageCapacity && Size >= sizeof(*Package) &&
            Package->PackageLength >= sizeof(*Package) && Package->PackageLength <= Size) {
          Print(L"Package %g mapped=%u extract=%u route=%u callback=%u\r\n",
                &Package->PackageListGuid, Driver != NULL,
                Access != NULL && Access->ExtractConfig != NULL,
                Access != NULL && Access->RouteConfig != NULL,
                Access != NULL && Access->Callback != NULL);
          if (!ReportFormSets(Package)) Print(L"FormSet inventory incomplete for package %g\r\n", &Package->PackageListGuid);
        } else Print(L"Package %u GUID unavailable\r\n", (UINT32)I);
        FreePool(Package);
      } else Print(L"Package %u GUID unavailable\r\n", (UINT32)I);
    } else Print(L"Package %u GUID unavailable\r\n", (UINT32)I);
  }
  FreePool(Handles);
  Print(L"Packages=%u Mapped=%u ConfigAccess=%u\r\n", (UINT32)Count, (UINT32)Mapped, (UINT32)AccessCount);
  Print(L"SH_DISCOVERY_OK\r\n");
  return EFI_SUCCESS;
}
