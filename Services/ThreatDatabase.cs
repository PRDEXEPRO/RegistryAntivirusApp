using System;
using System.Collections.Generic;
using System.Linq;
using Antivirus.Models;

namespace Antivirus.Services
{
    public class ThreatDatabase
    {
        private readonly List<MalwareSignature> _signatures;
        private readonly HashSet<string> _suspiciousUrls;
        private readonly HashSet<string> _suspiciousValues;

        public ThreatDatabase()
        {
            _signatures = new List<MalwareSignature>();
            _suspiciousUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            _suspiciousValues = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            InitializeSignatures();
            InitializeSuspiciousUrls();
            InitializeSuspiciousValues();
        }

        private void InitializeSignatures()
        {
            // Bilinen zararlı yazılım imzaları
            _signatures.Add(new MalwareSignature
            {
                RegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Run",
                KeyName = "WindowsUpdate",
                SuspiciousValue = "cmd.exe",
                Description = "Şüpheli Windows Update taklidi",
                Severity = ThreatSeverity.Critical
            });

            _signatures.Add(new MalwareSignature
            {
                RegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Run",
                KeyName = "svchost",
                SuspiciousValue = ".exe",
                Description = "SVCHOST taklidi (zararlı yazılım)",
                Severity = ThreatSeverity.Critical
            });

            _signatures.Add(new MalwareSignature
            {
                RegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Run",
                KeyName = "System",
                SuspiciousValue = "temp",
                Description = "Sistem taklidi başlangıç programı",
                Severity = ThreatSeverity.High
            });
        }

        private void InitializeSuspiciousUrls()
        {
            // Şüpheli URL'ler
            _suspiciousUrls.Add("search.yahoo.com");
            _suspiciousUrls.Add("search.bing.com");
            _suspiciousUrls.Add("www.search.com");
            _suspiciousUrls.Add("www.hooligans.com");
            _suspiciousUrls.Add("www.istart.com");
            _suspiciousUrls.Add("www.mysearch.com");
            _suspiciousUrls.Add("www.ask.com");
            _suspiciousUrls.Add("www.conduit.com");
            _suspiciousUrls.Add("www.trovi.com");
            _suspiciousUrls.Add("www.sweetim.com");
        }

        private void InitializeSuspiciousValues()
        {
            // Şüpheli değerler
            _suspiciousValues.Add("powershell -windowstyle hidden");
            _suspiciousValues.Add("cmd.exe /c");
            _suspiciousValues.Add("rundll32.exe");
            _suspiciousValues.Add("wscript.exe");
            _suspiciousValues.Add("cscript.exe");
            _suspiciousValues.Add("%temp%");
            _suspiciousValues.Add("%appdata%");
            _suspiciousValues.Add("temp\\");
            _suspiciousValues.Add("tmp\\");
        }

        public List<MalwareSignature> GetMalwareSignatures()
        {
            return _signatures;
        }

        public bool IsSuspiciousUrl(string url)
        {
            if (string.IsNullOrEmpty(url))
                return false;

            return _suspiciousUrls.Any(suspicious => 
                url.Contains(suspicious, StringComparison.OrdinalIgnoreCase));
        }

        public bool IsSuspiciousValue(string value)
        {
            if (string.IsNullOrEmpty(value))
                return false;

            return _suspiciousValues.Any(suspicious => 
                value.Contains(suspicious, StringComparison.OrdinalIgnoreCase));
        }
    }

    public class MalwareSignature
    {
        public string RegistryPath { get; set; } = string.Empty;
        public string KeyName { get; set; } = string.Empty;
        public string SuspiciousValue { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public ThreatSeverity Severity { get; set; }
    }
}


