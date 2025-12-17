namespace Antivirus.Models
{
    public class ThreatInfo
    {
        public string RegistryPath { get; set; } = string.Empty;
        public string KeyName { get; set; } = string.Empty;
        public string Value { get; set; } = string.Empty;
        public ThreatType Type { get; set; }
        public string Description { get; set; } = string.Empty;
        public ThreatSeverity Severity { get; set; }
        public ScanStatus Status { get; set; } = ScanStatus.Threat;
    }

    public enum ThreatType
    {
        StartupProgram,
        SuspiciousPath,
        BrowserHijacker,
        MalwareSignature,
        Unknown
    }

    public enum ThreatSeverity
    {
        Low,
        Medium,
        High,
        Critical
    }

    public enum ScanStatus
    {
        Clean,      // Temiz dosyalar
        Threat,     // Tehdit unsuru
        Skipped     // Atlanan/Taramaya gerek duyulmayan
    }
}

