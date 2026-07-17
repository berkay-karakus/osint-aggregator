import { useState } from 'react';
import axios from 'axios';

function App() {
  const [target, setTarget] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [result, setResult] = useState<any>(null);

  const handleAnalyze = async () => {
    if (!target) return;
    
    setLoading(true);
    setResult(null);

    try {
      const response = await axios.post('http://localhost:8080/api/v1/osint/analyze', {
        target: target
      });
      setResult(response.data);
    } catch (error: any) {
      console.error("API Hatası:", error);
      
      if (error.response && error.response.data && error.response.data.message) {
        setResult({ error: error.response.data.message });
      } else {
        setResult({ error: "Analiz sırasında sunucuya ulaşılamadı veya beklenmeyen bir hata oluştu." });
      }
    } finally {
      setLoading(false);
    }
  };

  // Skor renklerini Sigmoid matematiğimize uygun şekilde renklendiren yardımcı fonksiyon
  const getScoreColor = (score: number) => {
    if (score === 0) return 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30';
    if (score < 50) return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30';
    return 'text-red-400 bg-red-500/10 border-red-500/30';
  };

  return (
    <div className="min-h-screen bg-slate-900 text-slate-300 p-8 font-sans selection:bg-cyan-900">
      
      {/* Üst Başlık */}
      <div className="max-w-5xl mx-auto mb-10">
        <h1 className="text-3xl font-bold text-cyan-400 tracking-wide flex items-center gap-3">
          <span className="text-4xl">🛡️</span> OSINT & CTI Dashboard
        </h1>
        <p className="text-slate-400 mt-2 text-sm">Gelişmiş Tehdit İstihbaratı ve Altyapı Korelasyon Merkezi</p>
      </div>
      
      {/* Arama Çubuğu */}
      <div className="max-w-5xl mx-auto bg-slate-800 p-6 rounded-xl border border-slate-700 shadow-xl mb-8 flex gap-4">
        <input 
          type="text" 
          placeholder="Hedef IP veya Domain (Örn: 8.8.8.8 veya esrahelvaci.com)" 
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          className="flex-1 bg-slate-950 border border-slate-600 text-white rounded-lg px-4 py-3 focus:outline-none focus:border-cyan-500 transition-all"
        />
        <button 
          onClick={handleAnalyze} 
          disabled={loading || !target}
          className={`px-8 py-3 rounded-lg font-semibold tracking-wide transition-all ${
            loading || !target 
              ? 'bg-slate-700 text-slate-500 cursor-not-allowed' 
              : 'bg-cyan-600 hover:bg-cyan-500 text-white shadow-lg shadow-cyan-900/50'
          }`}
        >
          {loading ? 'Sorgulanıyor...' : 'Analizi Başlat'}
        </button>
      </div>

      {/* Sonuç Alanı */}
      {result && !result.error && (
        <div className="max-w-5xl mx-auto grid grid-cols-1 md:grid-cols-3 gap-6 animate-fade-in-up">
          
          {/* Sol Kolon: Ana Skor Göstergesi */}
          <div className="col-span-1 bg-slate-800 rounded-xl border border-slate-700 p-6 shadow-lg flex flex-col items-center justify-center text-center">
            <h2 className="text-sm font-semibold text-slate-400 uppercase tracking-widest mb-6">Kurumsal Risk Skoru</h2>
            <div className={`w-48 h-48 rounded-full flex items-baseline justify-center pt-16 border-4 ${getScoreColor(result.totalRiskScore)} shadow-inner`}>
              <span className="text-6xl font-black">
                {result.totalRiskScore}
              </span>
              <span className="text-xl text-slate-500 font-semibold ml-1">
                /100
              </span>
            </div>
            <div className="mt-8 w-full text-left text-sm space-y-3 bg-slate-900 p-4 rounded-lg border border-slate-700/50 text-slate-400">
              <p className="flex justify-between"><span>Sorgu ID:</span> <span className="font-mono text-slate-200">#{result.searchId}</span></p>
              <p className="flex justify-between"><span>Hedef:</span> <span className="font-mono text-slate-200">{result.target}</span></p>
              <p className="flex justify-between"><span>Durum:</span> <span className="text-cyan-400 font-semibold">{result.status}</span></p>
            </div>
          </div>

          {/* Sağ Kolon: Modüler İstihbarat Kartları */}
          <div className="col-span-2 space-y-6">
            
            {/* 1. Kart: VirusTotal (İtibar Analizi) */}
            <div className="bg-slate-800 rounded-xl border border-slate-700 p-6 shadow-lg">
              <div className="flex justify-between items-center mb-6 border-b border-slate-700 pb-3">
                <h3 className="text-lg font-semibold text-slate-200 flex items-center gap-2">
                  🦠 VirusTotal İtibar Motoru
                </h3>
                <span className={`px-3 py-1 rounded-full text-xs font-bold tracking-wide ${result.virusTotalDetails?.scanStatus === 'SUCCESS' ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' : 'bg-red-500/20 text-red-400 border border-red-500/30'}`}>
                  {result.virusTotalDetails?.scanStatus}
                </span>
              </div>
              
              <div className="grid grid-cols-3 gap-4 text-center">
                <div className="bg-slate-900 p-5 rounded-lg border border-slate-700">
                  <p className="text-slate-500 text-xs font-bold uppercase mb-1">Zararlı (Malicious)</p>
                  <p className={`text-4xl font-black ${result.virusTotalDetails?.maliciousCount > 0 ? 'text-red-500' : 'text-slate-300'}`}>
                    {result.virusTotalDetails?.maliciousCount ?? 0}
                  </p>
                </div>
                <div className="bg-slate-900 p-5 rounded-lg border border-slate-700">
                  <p className="text-slate-500 text-xs font-bold uppercase mb-1">Şüpheli (Suspicious)</p>
                  <p className={`text-4xl font-black ${result.virusTotalDetails?.suspiciousCount > 0 ? 'text-yellow-500' : 'text-slate-300'}`}>
                    {result.virusTotalDetails?.suspiciousCount ?? 0}
                  </p>
                </div>
                <div className="bg-slate-900 p-5 rounded-lg border border-slate-700">
                  <p className="text-slate-500 text-xs font-bold uppercase mb-1">Taranan Motor</p>
                  <p className="text-4xl font-black text-cyan-500">{result.virusTotalDetails?.totalEngines ?? 0}</p>
                </div>
              </div>
            </div>

            {/* 2. Kart: Shodan (Altyapı Analizi) */}
            <div className="bg-slate-800 rounded-xl border border-slate-700 p-6 shadow-lg">
              <div className="flex justify-between items-center mb-6 border-b border-slate-700 pb-3">
                <h3 className="text-lg font-semibold text-slate-200 flex items-center gap-2">
                  🌐 Shodan Altyapı Motoru
                </h3>
                <span className={`px-3 py-1 rounded-full text-xs font-bold tracking-wide ${result.shodanDetails?.apiStatus === 'SUCCESS' ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' : 'bg-red-500/20 text-red-400 border border-red-500/30'}`}>
                  {result.shodanDetails?.apiStatus}
                </span>
              </div>

              {result.shodanDetails?.apiStatus === 'SUCCESS' ? (
                <div>
                  <p className="text-slate-400 text-sm mb-3">Tespit Edilen Açık Portlar ({result.shodanDetails?.totalPortsFound}):</p>
                  <div className="flex flex-wrap gap-3">
                    {result.shodanDetails?.openPorts?.length > 0 ? (
                      result.shodanDetails.openPorts.map((port: number) => (
                        <span key={port} className="bg-slate-950 text-cyan-400 border border-cyan-900/50 px-4 py-2 rounded-lg font-mono text-sm shadow-sm">
                          {port}
                        </span>
                      ))
                    ) : (
                      <span className="text-slate-500 italic text-sm">Açık port bulunamadı veya altyapı maskelenmiş.</span>
                    )}
                  </div>
                </div>
              ) : (
                <div className="bg-red-500/10 border border-red-500/20 text-red-400 p-4 rounded-lg text-sm flex items-center gap-3">
                  <span>⚠️</span> Shodan taraması başarısız oldu veya hedefin altyapısına API erişimi kısıtlı (Örn: 403 Forbidden). Sistem diğer analizlerle risk skorunu hesaplamaya devam etti.
                </div>
              )}
            </div>

          </div>
        </div>
      )}

      {/* Hata Ekranı */}
      {result && result.error && (
        <div className="max-w-5xl mx-auto mt-6 bg-red-500/10 border border-red-500/30 text-red-400 p-6 rounded-xl text-center shadow-lg">
          <p className="font-semibold text-lg mb-1">Bağlantı Hatası</p>
          <p className="text-sm">{result.error}</p>
        </div>
      )}

    </div>
  );
}

export default App;