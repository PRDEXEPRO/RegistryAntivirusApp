using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using Antivirus.Models;
using Antivirus.Services;

namespace Antivirus
{
    public partial class MainWindow : Window
    {
        private readonly RegistryScanner _scanner;
        private readonly RegistryCleaner _cleaner;
        private ObservableCollection<ThreatInfoViewModel> _allResults;
        private ObservableCollection<ThreatInfoViewModel> _threats;
        private ObservableCollection<ThreatInfoViewModel> _cleanItems;
        private ObservableCollection<ThreatInfoViewModel> _skippedItems;
        private bool _isScanning = false;

        public MainWindow()
        {
            InitializeComponent();
            _scanner = new RegistryScanner();
            _cleaner = new RegistryCleaner();
            
            _allResults = new ObservableCollection<ThreatInfoViewModel>();
            _threats = new ObservableCollection<ThreatInfoViewModel>();
            _cleanItems = new ObservableCollection<ThreatInfoViewModel>();
            _skippedItems = new ObservableCollection<ThreatInfoViewModel>();
            
            threatsGrid.ItemsSource = _threats;
            cleanGrid.ItemsSource = _cleanItems;
            skippedGrid.ItemsSource = _skippedItems;
        }

        private async void BtnScan_Click(object sender, RoutedEventArgs e)
        {
            if (_isScanning)
                return;

            _isScanning = true;
            btnScan.IsEnabled = false;
            btnStop.IsEnabled = true;
            btnClean.IsEnabled = false;
            progressBar.Visibility = Visibility.Visible;
            progressBar.IsIndeterminate = true;
            
            _allResults.Clear();
            _threats.Clear();
            _cleanItems.Clear();
            _skippedItems.Clear();
            
            statusText.Text = "Tarama başlatılıyor...";
            UpdateCounts();
            scanTime.Text = "";

            var startTime = DateTime.Now;

            try
            {
                var results = await Task.Run(() => _scanner.ScanRegistry());
                
                Application.Current.Dispatcher.Invoke(() =>
                {
                    foreach (var result in results)
                    {
                        var viewModel = new ThreatInfoViewModel
                        {
                            RegistryPath = result.RegistryPath,
                            KeyName = result.KeyName,
                            Value = result.Value,
                            Type = result.Type,
                            Description = result.Description,
                            Severity = result.Severity,
                            Status = result.Status,
                            IsSelected = result.Status == ScanStatus.Threat
                        };
                        
                        _allResults.Add(viewModel);
                        
                        // Kategorilere göre ekle
                        if (result.Status == ScanStatus.Threat)
                        {
                            _threats.Add(viewModel);
                        }
                        else if (result.Status == ScanStatus.Clean)
                        {
                            _cleanItems.Add(viewModel);
                        }
                    }

                    var endTime = DateTime.Now;
                    var duration = endTime - startTime;
                    UpdateCounts();
                    scanTime.Text = $"Tarama Süresi: {duration.TotalSeconds:F2} saniye";
                    statusText.Text = $"Tarama tamamlandı. {_threats.Count} tehdit, {_cleanItems.Count} temiz kayıt tespit edildi.";
                });
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Tarama sırasında bir hata oluştu: {ex.Message}", 
                    "Hata", MessageBoxButton.OK, MessageBoxImage.Error);
                statusText.Text = "Tarama sırasında bir hata oluştu.";
            }
            finally
            {
                _isScanning = false;
                btnScan.IsEnabled = true;
                btnStop.IsEnabled = false;
                btnClean.IsEnabled = _threats.Count > 0;
                progressBar.Visibility = Visibility.Collapsed;
                progressBar.IsIndeterminate = false;
            }
        }

        private void BtnStop_Click(object sender, RoutedEventArgs e)
        {
            _isScanning = false;
            statusText.Text = "Tarama durduruldu.";
            btnScan.IsEnabled = true;
            btnStop.IsEnabled = false;
            progressBar.Visibility = Visibility.Collapsed;
        }

        private void BtnSkip_Click(object sender, RoutedEventArgs e)
        {
            var button = sender as Button;
            if (button?.Tag is ThreatInfoViewModel threat)
            {
                // Tehditler listesinden kaldır ve atlananlar listesine ekle
                if (_threats.Contains(threat))
                {
                    _threats.Remove(threat);
                    threat.Status = ScanStatus.Skipped;
                    _skippedItems.Add(threat);
                    UpdateCounts();
                    statusText.Text = $"'{threat.KeyName}' atlananlar listesine taşındı.";
                }
            }
        }

        private void BtnRestore_Click(object sender, RoutedEventArgs e)
        {
            var button = sender as Button;
            if (button?.Tag is ThreatInfoViewModel threat)
            {
                // Atlananlar listesinden kaldır ve tehditler listesine geri ekle
                if (_skippedItems.Contains(threat))
                {
                    _skippedItems.Remove(threat);
                    threat.Status = ScanStatus.Threat;
                    _threats.Add(threat);
                    UpdateCounts();
                    statusText.Text = $"'{threat.KeyName}' tehditler listesine geri eklendi.";
                }
            }
        }

        private async void BtnClean_Click(object sender, RoutedEventArgs e)
        {
            var selectedThreats = _threats.Where(t => t.IsSelected).ToList();
            
            if (selectedThreats.Count == 0)
            {
                MessageBox.Show("Temizlemek için en az bir tehdit seçmelisiniz.", 
                    "Uyarı", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var result = MessageBox.Show(
                $"{selectedThreats.Count} tehdit temizlenecek. Devam etmek istiyor musunuz?\n\n" +
                "UYARI: Bu işlem geri alınamaz! Sistem kayıt defteri değişiklikleri yapılacaktır.",
                "Onay", MessageBoxButton.YesNo, MessageBoxImage.Warning);

            if (result != MessageBoxResult.Yes)
                return;

            btnClean.IsEnabled = false;
            statusText.Text = "Temizleme işlemi başlatılıyor...";
            progressBar.Visibility = Visibility.Visible;
            progressBar.IsIndeterminate = true;

            try
            {
                int cleaned = 0;
                int failed = 0;

                await Task.Run(() =>
                {
                    foreach (var threat in selectedThreats)
                    {
                        try
                        {
                            if (_cleaner.RemoveThreat(threat))
                            {
                                cleaned++;
                            }
                            else
                            {
                                failed++;
                            }
                        }
                        catch
                        {
                            failed++;
                        }
                    }
                });

                Application.Current.Dispatcher.Invoke(() =>
                {
                    // Temizlenen tehditleri listeden kaldır
                    var toRemove = selectedThreats.Where(t => 
                        _threats.Contains(t) && 
                        _cleaner.WasRemoved(t.RegistryPath, t.KeyName)).ToList();
                    
                    foreach (var threat in toRemove)
                    {
                        _threats.Remove(threat);
                        _allResults.Remove(threat);
                    }

                    UpdateCounts();
                    statusText.Text = $"Temizleme tamamlandı. {cleaned} tehdit temizlendi, {failed} başarısız.";
                    
                    if (cleaned > 0)
                    {
                        MessageBox.Show(
                            $"{cleaned} tehdit başarıyla temizlendi.\n" +
                            (failed > 0 ? $"{failed} tehdit temizlenemedi (yetersiz yetki olabilir)." : ""),
                            "Bilgi", MessageBoxButton.OK, MessageBoxImage.Information);
                    }
                });
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Temizleme sırasında bir hata oluştu: {ex.Message}", 
                    "Hata", MessageBoxButton.OK, MessageBoxImage.Error);
                statusText.Text = "Temizleme sırasında bir hata oluştu.";
            }
            finally
            {
                btnClean.IsEnabled = _threats.Count > 0;
                progressBar.Visibility = Visibility.Collapsed;
                progressBar.IsIndeterminate = false;
            }
        }

        private void UpdateCounts()
        {
            threatCount.Text = $"Tehdit: {_threats.Count}";
            cleanCount.Text = $"Temiz: {_cleanItems.Count}";
            skippedCount.Text = $"Atlanan: {_skippedItems.Count}";
        }
    }

    public class ThreatInfoViewModel : ThreatInfo
    {
        public bool IsSelected { get; set; } = true;
    }
}
