using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.Win32;
using Antivirus.Models;

namespace Antivirus.Services
{
    public class RegistryScanner
    {
        private readonly ThreatDatabase _threatDatabase;

        public RegistryScanner()
        {
            _threatDatabase = new ThreatDatabase();
        }

        public List<ThreatInfo> ScanRegistry()
        {
            var results = new List<ThreatInfo>();

            // Startup programlarını tara (hem tehditleri hem temiz kayıtları)
            results.AddRange(ScanStartupProgramsWithClean());
            
            // Browser hijacker'ları tara
            results.AddRange(ScanBrowserHijackers());
            
            // Şüpheli kayıt defteri yollarını tara
            results.AddRange(ScanSuspiciousPaths());
            
            // Zararlı imzaları tara
            results.AddRange(ScanMalwareSignatures());

            return results;
        }

        private List<ThreatInfo> ScanStartupProgramsWithClean()
        {
            var results = new List<ThreatInfo>();
            var suspiciousPaths = new[] { "temp", "tmp", "%temp%", "appdata", "local\\temp" };

            // HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run
            results.AddRange(ScanRegistryKeyWithClean(
                Registry.CurrentUser,
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                ThreatType.StartupProgram,
                suspiciousPaths));

            // HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run
            try
            {
                results.AddRange(ScanRegistryKeyWithClean(
                    Registry.LocalMachine,
                    @"Software\Microsoft\Windows\CurrentVersion\Run",
                    ThreatType.StartupProgram,
                    suspiciousPaths));
            }
            catch (UnauthorizedAccessException) { }

            // HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce
            results.AddRange(ScanRegistryKeyWithClean(
                Registry.CurrentUser,
                @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                ThreatType.StartupProgram,
                suspiciousPaths));

            return results;
        }

        private List<ThreatInfo> ScanStartupPrograms()
        {
            var threats = new List<ThreatInfo>();
            var suspiciousPaths = new[] { "temp", "tmp", "%temp%", "appdata", "local\\temp" };

            // HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run
            threats.AddRange(ScanRegistryKey(
                Registry.CurrentUser,
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                ThreatType.StartupProgram,
                suspiciousPaths));

            // HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run
            try
            {
                threats.AddRange(ScanRegistryKey(
                    Registry.LocalMachine,
                    @"Software\Microsoft\Windows\CurrentVersion\Run",
                    ThreatType.StartupProgram,
                    suspiciousPaths));
            }
            catch (UnauthorizedAccessException) { }

            // HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce
            threats.AddRange(ScanRegistryKey(
                Registry.CurrentUser,
                @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                ThreatType.StartupProgram,
                suspiciousPaths));

            return threats;
        }

        private List<ThreatInfo> ScanBrowserHijackers()
        {
            var threats = new List<ThreatInfo>();

            // Chrome başlangıç sayfası
            try
            {
                using var chromeKey = Registry.CurrentUser.OpenSubKey(
                    @"Software\Google\Chrome\Main");
                if (chromeKey != null)
                {
                    var startPage = chromeKey.GetValue("Start Page")?.ToString();
                    if (!string.IsNullOrEmpty(startPage) && 
                        _threatDatabase.IsSuspiciousUrl(startPage))
                    {
                        threats.Add(new ThreatInfo
                        {
                            RegistryPath = @"HKEY_CURRENT_USER\Software\Google\Chrome\Main",
                            KeyName = "Start Page",
                            Value = startPage,
                            Type = ThreatType.BrowserHijacker,
                            Description = "Şüpheli Chrome başlangıç sayfası",
                            Severity = ThreatSeverity.High,
                            Status = ScanStatus.Threat
                        });
                    }
                }
            }
            catch { }

            // Edge başlangıç sayfası
            try
            {
                using var edgeKey = Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Edge\Main");
                if (edgeKey != null)
                {
                    var startPage = edgeKey.GetValue("Start Page")?.ToString();
                    if (!string.IsNullOrEmpty(startPage) && 
                        _threatDatabase.IsSuspiciousUrl(startPage))
                    {
                        threats.Add(new ThreatInfo
                        {
                            RegistryPath = @"HKEY_CURRENT_USER\Software\Microsoft\Edge\Main",
                            KeyName = "Start Page",
                            Value = startPage,
                            Type = ThreatType.BrowserHijacker,
                            Description = "Şüpheli Edge başlangıç sayfası",
                            Severity = ThreatSeverity.High,
                            Status = ScanStatus.Threat
                        });
                    }
                }
            }
            catch { }

            return threats;
        }

        private List<ThreatInfo> ScanSuspiciousPaths()
        {
            var threats = new List<ThreatInfo>();
            var suspiciousLocations = new[]
            {
                @"Software\Microsoft\Windows\CurrentVersion\Policies",
                @"Software\Policies",
                @"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"
            };

            foreach (var location in suspiciousLocations)
            {
                try
                {
                    using var key = Registry.CurrentUser.OpenSubKey(location);
                    if (key != null)
                    {
                        threats.AddRange(ScanRegistryKeyRecursive(key, location, ThreatType.SuspiciousPath));
                    }
                }
                catch { }
            }

            return threats;
        }

        private List<ThreatInfo> ScanMalwareSignatures()
        {
            var threats = new List<ThreatInfo>();
            var signatures = _threatDatabase.GetMalwareSignatures();

            foreach (var signature in signatures)
            {
                try
                {
                    using var key = Registry.CurrentUser.OpenSubKey(signature.RegistryPath);
                    if (key != null)
                    {
                        var value = key.GetValue(signature.KeyName)?.ToString();
                        if (!string.IsNullOrEmpty(value) && 
                            value.Contains(signature.SuspiciousValue, StringComparison.OrdinalIgnoreCase))
                        {
                        threats.Add(new ThreatInfo
                        {
                            RegistryPath = signature.RegistryPath,
                            KeyName = signature.KeyName,
                            Value = value,
                            Type = ThreatType.MalwareSignature,
                            Description = signature.Description,
                            Severity = signature.Severity,
                            Status = ScanStatus.Threat
                        });
                        }
                    }
                }
                catch { }
            }

            return threats;
        }

        private List<ThreatInfo> ScanRegistryKeyWithClean(
            RegistryKey rootKey,
            string subKeyPath,
            ThreatType threatType,
            string[] suspiciousPatterns)
        {
            var results = new List<ThreatInfo>();

            try
            {
                using var key = rootKey.OpenSubKey(subKeyPath);
                if (key == null)
                    return results;

                var valueNames = key.GetValueNames();
                var rootName = rootKey == Registry.CurrentUser ? "HKEY_CURRENT_USER" : "HKEY_LOCAL_MACHINE";

                foreach (var valueName in valueNames)
                {
                    var value = key.GetValue(valueName)?.ToString();
                    if (string.IsNullOrEmpty(value))
                        continue;

                    var isSuspicious = suspiciousPatterns.Any(pattern =>
                        value.Contains(pattern, StringComparison.OrdinalIgnoreCase));

                    results.Add(new ThreatInfo
                    {
                        RegistryPath = $"{rootName}\\{subKeyPath}",
                        KeyName = valueName,
                        Value = value,
                        Type = threatType,
                        Description = isSuspicious ? "Şüpheli başlangıç programı" : "Temiz başlangıç programı",
                        Severity = isSuspicious ? DetermineSeverity(value, threatType) : ThreatSeverity.Low,
                        Status = isSuspicious ? ScanStatus.Threat : ScanStatus.Clean
                    });
                }
            }
            catch (UnauthorizedAccessException) { }
            catch { }

            return results;
        }

        private List<ThreatInfo> ScanRegistryKey(
            RegistryKey rootKey,
            string subKeyPath,
            ThreatType threatType,
            string[] suspiciousPatterns)
        {
            var threats = new List<ThreatInfo>();

            try
            {
                using var key = rootKey.OpenSubKey(subKeyPath);
                if (key == null)
                    return threats;

                var valueNames = key.GetValueNames();
                foreach (var valueName in valueNames)
                {
                    var value = key.GetValue(valueName)?.ToString();
                    if (string.IsNullOrEmpty(value))
                        continue;

                    var isSuspicious = suspiciousPatterns.Any(pattern =>
                        value.Contains(pattern, StringComparison.OrdinalIgnoreCase));

                    if (isSuspicious)
                    {
                        var rootName = rootKey == Registry.CurrentUser ? "HKEY_CURRENT_USER" : "HKEY_LOCAL_MACHINE";
                        threats.Add(new ThreatInfo
                        {
                            RegistryPath = $"{rootName}\\{subKeyPath}",
                            KeyName = valueName,
                            Value = value,
                            Type = threatType,
                            Description = "Şüpheli başlangıç programı",
                            Severity = DetermineSeverity(value, threatType),
                            Status = ScanStatus.Threat
                        });
                    }
                }
            }
            catch (UnauthorizedAccessException) { }
            catch { }

            return threats;
        }

        private List<ThreatInfo> ScanRegistryKeyRecursive(
            RegistryKey key,
            string currentPath,
            ThreatType threatType,
            int depth = 0)
        {
            var threats = new List<ThreatInfo>();

            if (depth > 3) // Derinlik sınırı
                return threats;

            try
            {
                var valueNames = key.GetValueNames();
                foreach (var valueName in valueNames)
                {
                    var value = key.GetValue(valueName)?.ToString();
                    if (!string.IsNullOrEmpty(value) && 
                        _threatDatabase.IsSuspiciousValue(value))
                    {
                        threats.Add(new ThreatInfo
                        {
                            RegistryPath = $"HKEY_CURRENT_USER\\{currentPath}",
                            KeyName = valueName,
                            Value = value,
                            Type = threatType,
                            Description = "Şüpheli kayıt defteri değeri",
                            Severity = ThreatSeverity.Medium,
                            Status = ScanStatus.Threat
                        });
                    }
                }

                var subKeyNames = key.GetSubKeyNames();
                foreach (var subKeyName in subKeyNames)
                {
                    try
                    {
                        using var subKey = key.OpenSubKey(subKeyName);
                        if (subKey != null)
                        {
                            threats.AddRange(ScanRegistryKeyRecursive(
                                subKey,
                                $"{currentPath}\\{subKeyName}",
                                threatType,
                                depth + 1));
                        }
                    }
                    catch { }
                }
            }
            catch { }

            return threats;
        }

        private ThreatSeverity DetermineSeverity(string value, ThreatType type)
        {
            if (type == ThreatType.BrowserHijacker)
                return ThreatSeverity.High;

            if (value.Contains("temp", StringComparison.OrdinalIgnoreCase) ||
                value.Contains("tmp", StringComparison.OrdinalIgnoreCase))
                return ThreatSeverity.Medium;

            if (value.Contains(".exe", StringComparison.OrdinalIgnoreCase) &&
                !value.Contains("Windows", StringComparison.OrdinalIgnoreCase) &&
                !value.Contains("Program Files", StringComparison.OrdinalIgnoreCase))
                return ThreatSeverity.High;

            return ThreatSeverity.Medium;
        }
    }
}

