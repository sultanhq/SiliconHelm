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

EFI_STATUS EFIAPI UefiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
  EFI_STATUS Status;
  EFI_HII_DATABASE_PROTOCOL *Db = NULL;
  EFI_HII_CONFIG_ROUTING_PROTOCOL *Routing = NULL;
  EFI_HII_HANDLE *Handles = NULL;
  UINTN Bytes = 0, Count, I, Mapped = 0, AccessCount = 0;
  Print(L"SiliconHelm 0.4.6 | READ-ONLY UEFI inventory\r\n");
  Status = gBS->LocateProtocol(&gEfiHiiConfigRoutingProtocolGuid, NULL, (VOID **)&Routing);
  Print(L"ConfigRouting: %r\r\n", Status);
  Status = gBS->LocateProtocol(&gEfiHiiDatabaseProtocolGuid, NULL, (VOID **)&Db);
  if (EFI_ERROR(Status) || Db == NULL) return EFI_ERROR(Status) ? Status : EFI_NOT_FOUND;
  Status = Db->ListPackageLists(Db, EFI_HII_PACKAGE_TYPE_ALL, NULL, &Bytes, NULL);
  if (Status != EFI_BUFFER_TOO_SMALL || Bytes == 0 ||
      Bytes > 1024 * 1024 || Bytes % sizeof(EFI_HII_HANDLE) != 0) return EFI_COMPROMISED_DATA;
  Handles = AllocatePool(Bytes);
  if (Handles == NULL) return EFI_OUT_OF_RESOURCES;
  Status = Db->ListPackageLists(Db, EFI_HII_PACKAGE_TYPE_ALL, NULL, &Bytes, Handles);
  if (EFI_ERROR(Status) || Bytes % sizeof(EFI_HII_HANDLE) != 0) {
    FreePool(Handles);
    return EFI_ERROR(Status) ? Status : EFI_COMPROMISED_DATA;
  }
  Count = Bytes / sizeof(EFI_HII_HANDLE);
  for (I = 0; I < Count; ++I) {
    EFI_HANDLE Driver = NULL;
    EFI_HII_CONFIG_ACCESS_PROTOCOL *Access = NULL;
    EFI_HII_PACKAGE_LIST_HEADER *Package = NULL;
    UINTN Size = 0;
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
      Package = AllocatePool(Size);
      if (Package != NULL) {
        Status = Db->ExportPackageLists(Db, Handles[I], &Size, Package);
        if (!EFI_ERROR(Status) && Size >= sizeof(*Package) &&
            Package->PackageLength >= sizeof(*Package) && Package->PackageLength <= Size) {
          Print(L"Package %g mapped=%u extract=%u route=%u callback=%u\r\n",
                &Package->PackageListGuid, Driver != NULL,
                Access != NULL && Access->ExtractConfig != NULL,
                Access != NULL && Access->RouteConfig != NULL,
                Access != NULL && Access->Callback != NULL);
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
