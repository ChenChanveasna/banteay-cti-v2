import { createTheme, alpha } from '@mui/material/styles'

/** Entity-type colour coding, kept in step with the backend graph palette. */
export const TYPE_COLORS: Record<string, string> = {
  'threat-actor': '#ff5252', 'intrusion-set': '#ff7043', campaign: '#ffa726',
  incident: '#f4511e',
  malware: '#ec407a', tool: '#ab47bc', 'attack-pattern': '#7e57c2',
  vulnerability: '#ef5350', identity: '#26a69a', sector: '#26a69a',
  location: '#66bb6a', infrastructure: '#5c6bc0',
  ipv4: '#42a5f5', ipv6: '#42a5f5', cidr: '#42a5f5', domain: '#29b6f6',
  url: '#26c6da', md5: '#ffca28', sha1: '#ffca28', sha256: '#ffca28',
  sha512: '#ffca28', file_name: '#ffb74d', file_path: '#ffb74d',
  email: '#8d6e63', asn: '#78909c', registry_key: '#a1887f',
  btc_address: '#9ccc65',
}
export const typeColor = (t?: string) => (t && TYPE_COLORS[t]) || '#90a4ae'

export const VERDICT_COLORS: Record<string, string> = {
  malicious: '#ff5252', suspicious: '#ffa726', benign: '#66bb6a',
  unknown: '#78909c',
}
/** Traffic Light Protocol, in this theme's palette (not FIRST's print colours) so it sits with the other chips. */
export const TLP_COLORS: Record<string, string> = {
  clear: '#8fa3b8', green: '#66bb6a', amber: '#ffa726', 'amber+strict': '#ffa726', red: '#ff5252',
}
export const SEVERITY_COLORS: Record<string, string> = {
  critical: '#ff1744', high: '#ff5252', medium: '#ffa726', low: '#ffd54f',
  informational: '#78909c',
}

export const theme = createTheme({
  palette: {
    mode: 'dark',
    primary: { main: '#00b8d4' },
    secondary: { main: '#7e57c2' },
    error: { main: '#ff5252' },
    warning: { main: '#ffa726' },
    success: { main: '#66bb6a' },
    info: { main: '#29b6f6' },
    background: { default: '#0b1017', paper: '#111923' },
    divider: '#1e2b3a',
    text: { primary: '#e3ecf5', secondary: '#8fa3b8' },
  },
  shape: { borderRadius: 6 },
  typography: {
    fontFamily: '"Inter","Roboto","Helvetica Neue",Arial,"Noto Sans Khmer",sans-serif',
    fontSize: 13,
    h4: { fontWeight: 600, letterSpacing: '-0.02em' },
    h5: { fontWeight: 600, letterSpacing: '-0.01em' },
    h6: { fontWeight: 600, fontSize: '1rem' },
    subtitle2: { fontWeight: 600, fontSize: '0.78rem', letterSpacing: '0.04em' },
    caption: { fontSize: '0.72rem' },
  },
  components: {
    MuiCssBaseline: {
      styleOverrides: { body: { backgroundColor: '#0b1017' } },
    },
    MuiPaper: {
      styleOverrides: {
        root: { backgroundImage: 'none', border: '1px solid #1e2b3a' },
      },
    },
    MuiCard: { defaultProps: { elevation: 0 } },
    MuiButton: {
      defaultProps: { disableElevation: true, size: 'small' },
      styleOverrides: { root: { textTransform: 'none', fontWeight: 600 } },
    },
    // A ButtonGroup hands its own size (default medium) to its buttons, overriding MuiButton's small,
    // and sits on the text baseline where a Button is vertical-align: middle: next to plain buttons it
    // was taller and higher.
    MuiButtonGroup: {
      defaultProps: { disableElevation: true, size: 'small' },
      styleOverrides: { root: { verticalAlign: 'middle' } },
    },
    MuiChip: {
      styleOverrides: {
        root: { fontWeight: 600, fontSize: '0.7rem', height: 22 },
        sizeSmall: { height: 20 },
      },
    },
    MuiTableCell: {
      styleOverrides: {
        root: { borderColor: '#1a2634', padding: '7px 12px', fontSize: '0.8rem' },
        head: {
          fontWeight: 700, fontSize: '0.68rem', letterSpacing: '0.06em',
          textTransform: 'uppercase', color: '#8fa3b8',
          backgroundColor: alpha('#0b1017', 0.7),
        },
      },
    },
    MuiTooltip: {
      styleOverrides: {
        tooltip: { fontSize: '0.72rem', backgroundColor: '#1c2734',
                   border: '1px solid #2b3a4d' },
      },
    },
    MuiTextField: { defaultProps: { size: 'small' } },
    MuiSelect: { defaultProps: { size: 'small' } },
    MuiTab: {
      styleOverrides: {
        root: { textTransform: 'none', fontWeight: 600, minHeight: 42,
                fontSize: '0.82rem' },
      },
    },
    MuiLinearProgress: { styleOverrides: { root: { borderRadius: 3 } } },
  },
})
