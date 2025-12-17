using System;
using System.Collections.Generic;
using Microsoft.Win32;
using Antivirus.Models;

namespace Antivirus.Services
{
    public class RegistryCleaner
    {
        private readonly HashSet<string> _removedKeys = new HashSet<string>();

        public bool RemoveThreat(ThreatInfo threat)
        {
            try
            {
                var registryPath = threat.RegistryPath;
                var keyName = threat.KeyName;

                // HKEY_CURRENT_USER veya HKEY_LOCAL_MACHINE'i ayır
                RegistryKey? rootKey = null;
                string? subKeyPath = null;

                if (registryPath.StartsWith("HKEY_CURRENT_USER\\"))
                {
                    rootKey = Registry.CurrentUser;
                    subKeyPath = registryPath.Substring("HKEY_CURRENT_USER\\".Length);
                }
                else if (registryPath.StartsWith("HKEY_LOCAL_MACHINE\\"))
                {
                    rootKey = Registry.LocalMachine;
                    subKeyPath = registryPath.Substring("HKEY_LOCAL_MACHINE\\".Length);
                }
                else
                {
                    return false;
                }

                if (rootKey == null || subKeyPath == null)
                {
                    return false;
                }

                // Son anahtarı ve değer adını ayır
                var lastBackslash = subKeyPath.LastIndexOf('\\');
                if (lastBackslash == -1)
                    return false;

                var parentPath = subKeyPath.Substring(0, lastBackslash);
                var valueName = keyName;

                using var parentKey = rootKey.OpenSubKey(parentPath, true);
                if (parentKey == null)
                    return false;

                // Değeri sil
                if (parentKey.GetValue(valueName) != null)
                {
                    parentKey.DeleteValue(valueName, false);
                    _removedKeys.Add($"{registryPath}\\{keyName}");
                    return true;
                }

                return false;
            }
            catch (UnauthorizedAccessException)
            {
                // Yetersiz yetki - yönetici hakları gerekebilir
                return false;
            }
            catch (Exception)
            {
                return false;
            }
        }

        public bool WasRemoved(string registryPath, string keyName)
        {
            return _removedKeys.Contains($"{registryPath}\\{keyName}");
        }
    }
}

