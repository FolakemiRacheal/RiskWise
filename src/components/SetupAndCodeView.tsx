import { useEffect, useState } from 'react';
import { Check, Copy, Download, FileCode2, FolderArchive, Terminal } from 'lucide-react';
import { api } from '../lib/api.ts';

interface CodeFileEntry {
  relPath: string;
  content: string;
}

export function SetupAndCodeView() {
  const [extensionTarget, setExtensionTarget] = useState<'live' | 'local'>('live');
  const [codeSuite, setCodeSuite] = useState<'django' | 'extension'>('django');
  const [files, setFiles] = useState<{
    django_backend: CodeFileEntry[];
    browser_extension: CodeFileEntry[];
  }>({
    django_backend: [],
    browser_extension: [],
  });
  const [selectedPath, setSelectedPath] = useState<string>('scanner/threat_engine.py');
  const [copiedCode, setCopiedCode] = useState(false);
  const [copiedCurl, setCopiedCurl] = useState(false);

  useEffect(() => {
    api.getCodeFiles().then((data) => {
      setFiles(data);
    }).catch(() => {});
  }, []);

  const activeFileList =
    codeSuite === 'django' ? files.django_backend : files.browser_extension;

  const currentFile =
    activeFileList.find((f) => f.relPath === selectedPath) ?? activeFileList[0];

  const handleSuiteChange = (suite: 'django' | 'extension') => {
    setCodeSuite(suite);
    const list = suite === 'django' ? files.django_backend : files.browser_extension;
    if (list.length > 0) {
      const preferred =
        suite === 'django'
          ? list.find((f) => f.relPath === 'scanner/threat_engine.py')
          : list.find((f) => f.relPath === 'background.js');
      setSelectedPath((preferred ?? list[0]).relPath);
    }
  };

  const liveOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';
  const curlSnippet = `curl -X POST "${liveOrigin}/api/links/scan/" \\
  -H "Content-Type: application/json" \\
  -d '{"url": "https://login-microsoftonline-verify.com/auth", "client_source": "browser_extension"}'`;

  const handleCopyCode = () => {
    if (!currentFile) return;
    navigator.clipboard.writeText(currentFile.content);
    setCopiedCode(true);
    setTimeout(() => setCopiedCode(false), 1500);
  };

  const handleCopyCurl = () => {
    navigator.clipboard.writeText(curlSnippet);
    setCopiedCurl(true);
    setTimeout(() => setCopiedCurl(false), 1500);
  };

  return (
    <div className="space-y-6">
      {/* Two-Column Download & Setup Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
        {/* Browser Extension Package */}
        <section className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between space-y-5">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-base font-semibold text-slate-900">
                01. Browser Extension (Manifest V3)
              </h2>
              <FolderArchive className="w-4 h-4 text-slate-400" />
            </div>
            <p className="text-sm text-slate-600 leading-relaxed">
              Load this unpacked extension into Chrome, Edge, or Brave to intercept every clicked link via{' '}
              <span className="font-mono text-xs text-slate-800">content.js</span> and{' '}
              <span className="font-mono text-xs text-slate-800">webNavigation</span>, trigger desktop threat notifications, and block malicious destinations before they load.
            </p>

            <div className="pt-2">
              <div className="text-xs font-medium text-slate-700 mb-2">
                Pre-configure Extension API Target
              </div>
              <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
                <button
                  type="button"
                  onClick={() => setExtensionTarget('live')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    extensionTarget === 'live'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Live Console API
                </button>
                <button
                  type="button"
                  onClick={() => setExtensionTarget('local')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    extensionTarget === 'local'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Local DRF (127.0.0.1:8000)
                </button>
              </div>
              <div className="mt-2 font-mono text-[11px] text-slate-500 break-all">
                Endpoint: {extensionTarget === 'live' ? liveOrigin : 'http://127.0.0.1:8000'}/api/links/scan/
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <span className="text-xs text-slate-500">
              Unzip &rarr; chrome://extensions &rarr; Load unpacked
            </span>
            <a
              href={`/api/export/extension.zip?target=${extensionTarget}`}
              download="riskwise-browser-extension.zip"
              className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-brand-700 hover:bg-brand-800 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              Download Extension (.zip)
            </a>
          </div>
        </section>

        {/* Django REST Framework Backend Package */}
        <section className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between space-y-5">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-base font-semibold text-slate-900">
                02. Django REST Framework Backend
              </h2>
              <FileCode2 className="w-4 h-4 text-slate-400" />
            </div>
            <p className="text-sm text-slate-600 leading-relaxed">
              Complete Python &amp; Django REST Framework project featuring{' '}
              <span className="font-mono text-xs text-slate-800">ThreatSignature</span>,{' '}
              <span className="font-mono text-xs text-slate-800">ClickedLinkRecord</span>, and{' '}
              <span className="font-mono text-xs text-slate-800">SecurityAlert</span> models, serializers, ViewSets, management seeder, and unit tests.
            </p>

            <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg font-mono text-xs text-slate-700 space-y-1">
              <div>pip install -r requirements.txt</div>
              <div>python manage.py migrate &amp;&amp; python manage.py seed_threats</div>
              <div>python manage.py runserver 0.0.0.0:8000</div>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <span className="text-xs text-slate-500">
              Django 5 + DRF 3.15 + django-cors-headers
            </span>
            <a
              href="/api/export/drf-backend.zip"
              download="riskwise-django-rest-framework.zip"
              className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-slate-900 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              Download DRF Backend (.zip)
            </a>
          </div>
        </section>
      </div>

      {/* Live API Verification Snippet */}
      <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-3">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-slate-500" />
            <h3 className="text-sm font-semibold text-slate-900">
              Verify Real-Time Scanning via REST API
            </h3>
          </div>
          <button
            type="button"
            onClick={handleCopyCurl}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-brand-700 hover:text-brand-800 whitespace-nowrap"
          >
            {copiedCurl ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
            {copiedCurl ? 'Copied' : 'Copy cURL'}
          </button>
        </div>
        <pre className="p-4 bg-slate-900 text-slate-100 rounded-lg font-mono text-xs overflow-x-auto leading-relaxed">
          {curlSnippet}
        </pre>
      </section>

      {/* Source Code Inspector */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg self-start">
            <button
              type="button"
              onClick={() => handleSuiteChange('django')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                codeSuite === 'django'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Django REST Framework Source
            </button>
            <button
              type="button"
              onClick={() => handleSuiteChange('extension')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                codeSuite === 'extension'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Browser Extension Source
            </button>
          </div>

          <button
            type="button"
            onClick={handleCopyCode}
            disabled={!currentFile}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 whitespace-nowrap"
          >
            {copiedCode ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
            {copiedCode ? 'Copied file' : 'Copy file'}
          </button>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 min-h-[420px]">
          <div className="lg:col-span-3 border-b lg:border-b-0 lg:border-r border-slate-200 bg-slate-50/60 p-2 space-y-0.5 max-h-[480px] overflow-y-auto">
            {activeFileList.map((file) => (
              <button
                key={file.relPath}
                type="button"
                onClick={() => setSelectedPath(file.relPath)}
                className={`w-full text-left px-3 py-2 rounded-md font-mono text-xs truncate transition-colors ${
                  currentFile?.relPath === file.relPath
                    ? 'bg-white text-slate-900 font-semibold border border-slate-200'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
                }`}
              >
                {file.relPath}
              </button>
            ))}
          </div>

          <div className="lg:col-span-9 bg-slate-950 text-slate-100 p-5 overflow-auto max-h-[480px]">
            <pre className="font-mono text-xs leading-relaxed whitespace-pre">
              {currentFile?.content || 'Loading source files...'}
            </pre>
          </div>
        </div>
      </section>
    </div>
  );
}
