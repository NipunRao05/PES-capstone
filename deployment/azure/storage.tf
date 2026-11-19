resource "azurerm_managed_disk" "data" {
  name                          = "${var.name_prefix}-data"
  location                      = var.resource_location
  resource_group_name           = azurerm_resource_group.honeypot.name
  storage_account_type          = var.disk_storage_type
  create_option                 = "Empty"
  disk_size_gb                  = var.data_disk_size_gb
  tags                          = local.tags
  network_access_policy         = "DenyAll"
  public_network_access_enabled = false

  lifecycle { prevent_destroy = false }
}
resource "azurerm_virtual_machine_data_disk_attachment" "data" {
  managed_disk_id    = azurerm_managed_disk.data.id
  virtual_machine_id = azurerm_linux_virtual_machine.honeypot.id
  lun                = 0
  caching            = "None"
}
