import type { Metadata } from 'next';
import './globals.css';
import { AuthProvider } from '@/lib/auth';
import { ThemeProvider } from '@/lib/theme';

export const metadata: Metadata = {
  title: 'SentinelScope | Automated Security Assessment Platform',
  description: 'Evidence-driven automated security assessment platform for authorized applications only.',
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script
          dangerouslySetInnerHTML={{
            __html: `(function() {
              try {
                var validThemes = [
                  'original',
                  'midnight-security',
                  'arctic-light',
                  'cyber-neon',
                  'graphite-pro',
                  'ocean-blue',
                  'emerald-operations',
                  'royal-violet',
                  'warm-sand',
                  'high-contrast'
                ];
                var t = localStorage.getItem('sentinelscope_theme');
                if (t && validThemes.indexOf(t) !== -1) {
                  document.documentElement.setAttribute('data-theme', t);
                } else {
                  document.documentElement.setAttribute('data-theme', 'original');
                }
              } catch(e) {
                document.documentElement.setAttribute('data-theme', 'original');
              }
            })()`,
          }}
        />
      </head>
      <body>
        <ThemeProvider>
          <AuthProvider>{children}</AuthProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}

