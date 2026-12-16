import { IpAssessment } from './types';

// Convert IPv4 string to 32-bit unsigned integer (0 if invalid)
export function ipToInt(ip: string): number {
  if (!ip || typeof ip !== 'string') return 0;
  let normalized = ip.trim();
  if (normalized.startsWith('::ffff:')) {
    normalized = normalized.substring(7);
  }
  const parts = normalized.split('.');
  if (parts.length !== 4) return 0;
  let result = 0;
  for (let i = 0; i < 4; i++) {
    if (!/^\d{1,3}$/.test(parts[i])) return 0;
    const octet = Number(parts[i]);
    if (octet < 0 || octet > 255) return 0;
    result = ((result << 8) | octet) >>> 0;
  }
  return result;
}

// Convert CIDR notation to [startInt, endInt]
export function cidrToRange(cidr: string): [number, number] | null {
  if (!cidr || typeof cidr !== 'string' || !cidr.includes('/')) return null;
  const [baseIp, maskStr] = cidr.trim().split('/');
  if (!/^\d{1,2}$/.test(maskStr)) return null;
  const mask = Number(maskStr);
  if (mask < 0 || mask > 32) return null;
  const baseInt = ipToInt(baseIp);
  if (baseInt === 0 && baseIp.trim() !== '0.0.0.0') return null;
  const netmask = mask === 0 ? 0 : (~0 << (32 - mask)) >>> 0;
  const start = (baseInt & netmask) >>> 0;
  const count = mask === 32 ? 1 : Math.pow(2, 32 - mask);
  const end = (start + count - 1) >>> 0;
  return [start, end];
}

function compileRanges(cidrs: string[]): Array<[number, number]> {
  const raw: Array<[number, number]> = [];
  for (const cidr of cidrs) {
    const range = cidrToRange(cidr);
    if (range) raw.push(range);
  }
  raw.sort((a, b) => (a[0] !== b[0] ? a[0] - b[0] : a[1] - b[1]));
  const merged: Array<[number, number]> = [];
  for (const [start, end] of raw) {
    const prev = merged[merged.length - 1];
    if (prev && start <= prev[1] + 1) {
      if (end > prev[1]) prev[1] = end;
    } else {
      merged.push([start, end]);
    }
  }
  return merged;
}

function inRanges(target: number, ranges: Array<[number, number]>): boolean {
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const [start, end] = ranges[mid];
    if (target < start) {
      hi = mid - 1;
    } else if (target > end) {
      lo = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

/**
 * Universal Datacenter, Cloud, Hosting & Proxy CIDRs
 * Covers global clouds (AWS, GCP, Azure, DO, Hetzner, OVH, Linode, Oracle, Vultr)
 * and regional/domestic datacenters.
 */
const UNIVERSAL_DATACENTER_CIDRS: string[] = [
  // AWS
  '3.0.0.0/9', '13.32.0.0/11', '18.0.0.0/9', '34.192.0.0/10', '35.156.0.0/14',
  '52.0.0.0/10', '54.0.0.0/8', '99.77.0.0/16', '99.79.0.0/16', '99.80.0.0/15', '99.82.0.0/15',
  // Azure
  '13.64.0.0/11', '13.96.0.0/13', '13.104.0.0/14', '20.0.0.0/8', '40.64.0.0/10',
  '51.140.0.0/14', '52.136.0.0/13', '104.40.0.0/13', '137.116.0.0/14', '138.91.0.0/16',
  '157.55.0.0/16', '168.61.0.0/16', '168.62.0.0/15',
  // Google Cloud
  '34.64.0.0/10', '35.184.0.0/13', '35.192.0.0/11', '35.224.0.0/12', '35.240.0.0/13',
  '104.196.0.0/14', '130.211.0.0/16', '172.217.0.0/16', '173.194.0.0/16', '173.255.112.0/20',
  // DigitalOcean
  '104.131.0.0/16', '104.248.0.0/16', '138.68.0.0/16', '138.197.0.0/16', '142.93.0.0/16',
  '157.230.0.0/16', '159.65.0.0/16', '159.89.0.0/16', '159.203.0.0/16', '165.22.0.0/16',
  '165.227.0.0/16', '167.71.0.0/16', '167.99.0.0/16', '178.62.0.0/16', '188.166.0.0/16',
  '188.226.128.0/17', '198.199.64.0/18', '206.189.0.0/16', '207.154.192.0/18',
  // Hetzner
  '5.9.0.0/16', '78.46.0.0/15', '88.198.0.0/16', '94.130.0.0/16', '95.216.0.0/15',
  '116.202.0.0/15', '128.140.0.0/15', '135.181.0.0/16', '136.243.0.0/16', '138.201.0.0/16',
  '142.132.0.0/16', '144.76.0.0/16', '148.251.0.0/16', '159.69.0.0/16', '162.55.0.0/16',
  '168.119.0.0/16', '176.9.0.0/16', '178.63.0.0/16', '188.40.0.0/16', '195.201.0.0/16',
  '213.133.96.0/19', '213.239.192.0/18',
  // OVH
  '5.39.0.0/16', '5.135.0.0/16', '5.196.0.0/16', '15.204.0.0/16', '15.235.0.0/16',
  '37.59.0.0/16', '37.187.0.0/16', '46.105.0.0/16', '51.38.0.0/16', '51.68.0.0/14',
  '51.75.0.0/14', '51.77.0.0/16', '51.83.0.0/14', '51.89.0.0/16', '51.91.0.0/16',
  '51.159.0.0/16', '51.178.0.0/16', '51.194.0.0/15', '51.210.0.0/16', '51.222.0.0/16',
  '51.254.0.0/15', '54.36.0.0/14', '57.128.0.0/14', '91.121.0.0/16', '92.222.0.0/16',
  '94.23.0.0/16', '135.125.0.0/16', '137.74.0.0/16', '139.99.0.0/16', '141.94.0.0/15',
  '142.4.192.0/19', '144.217.0.0/16', '145.239.0.0/16', '147.135.0.0/16', '149.202.0.0/16',
  '151.80.0.0/16', '158.69.0.0/16', '167.114.0.0/16', '176.31.0.0/16', '178.32.0.0/15',
  '188.165.0.0/16', '198.245.48.0/20', '198.27.64.0/18', '198.50.128.0/17',
  '213.186.32.0/19', '213.251.128.0/18',
  // Linode / Akamai
  '45.33.0.0/16', '45.56.64.0/18', '45.79.0.0/16', '50.116.0.0/18', '66.175.208.0/20',
  '66.228.32.0/19', '69.164.192.0/19', '72.14.176.0/20', '74.207.224.0/19', '96.126.96.0/19',
  '104.200.16.0/20', '104.237.128.0/19', '139.144.0.0/16', '139.162.0.0/16', '172.104.0.0/15',
  '173.230.128.0/19', '173.255.192.0/18', '178.79.128.0/18', '192.155.80.0/20', '198.58.96.0/19',
  // Vultr / Choopa
  '45.32.0.0/16', '45.63.0.0/16', '45.76.0.0/15', '66.42.32.0/19', '95.179.128.0/17',
  '104.156.224.0/19', '104.238.128.0/17', '107.191.32.0/19', '108.61.0.0/16', '136.244.64.0/18',
  '140.82.0.0/18', '141.164.32.0/19', '144.202.0.0/16', '149.28.0.0/16', '155.138.128.0/17',
  '167.179.64.0/18', '199.247.0.0/17', '207.148.0.0/17', '207.246.64.0/18', '208.76.220.0/22',
  '209.222.0.0/19', '216.155.128.0/19', '216.238.64.0/18', '217.69.0.0/20',
  // Contabo
  '5.189.128.0/18', '37.221.192.0/19', '62.171.128.0/18', '144.91.64.0/18', '154.53.32.0/19',
  '161.97.64.0/18', '173.212.192.0/18', '173.249.0.0/18', '185.168.8.0/22', '194.163.128.0/18',
  '194.26.228.0/22', '213.136.64.0/18',
  // Oracle Cloud
  '129.146.0.0/15', '129.150.0.0/15', '129.213.0.0/16', '130.35.0.0/16', '130.61.0.0/16',
  '132.145.0.0/16', '138.1.0.0/16', '140.238.0.0/15', '141.144.0.0/14', '144.24.0.0/16',
  '147.154.0.0/16', '150.136.0.0/16', '152.67.0.0/16', '152.70.0.0/16', '158.101.0.0/16',
  '168.138.0.0/16', '193.122.0.0/16',
  // Alibaba Cloud
  '8.128.0.0/10', '47.74.0.0/15', '47.88.0.0/14', '47.92.0.0/14', '47.240.0.0/13',
  '47.254.0.0/16', '149.129.0.0/16', '161.117.0.0/16', '198.11.128.0/18',
  // Tencent Cloud
  '43.128.0.0/11', '49.51.0.0/16', '119.28.0.0/15', '129.226.0.0/16', '150.109.0.0/16',
  '159.75.0.0/16', '162.14.0.0/16', '170.106.0.0/16', '180.184.0.0/16',
  // Scaleway
  '51.15.0.0/16', '51.158.0.0/15', '62.210.0.0/16', '151.115.0.0/16', '163.172.0.0/16',
  '195.154.0.0/16', '212.47.224.0/19', '212.129.0.0/18',
  // Leaseweb
  '46.166.128.0/18', '84.16.224.0/19', '85.17.0.0/16', '95.211.0.0/16', '178.162.192.0/18',
  '209.58.128.0/18', '217.20.112.0/20',
  // Hostinger
  '31.220.0.0/16', '45.13.252.0/22', '45.84.204.0/22', '84.32.84.0/22', '93.188.160.0/20',
  '145.14.144.0/22', '145.14.152.0/21', '185.158.112.0/22', '185.173.112.0/22', '185.201.8.0/22',
  '185.215.180.0/22', '185.224.136.0/22', '194.5.156.0/22',
  // Netcup
  '37.120.160.0/19', '46.38.224.0/19', '79.143.176.0/20', '89.58.0.0/18', '94.16.16.0/20',
  '152.53.0.0/16', '188.68.32.0/19', '193.30.120.0/21', '202.61.192.0/18',
  // Tor Exit Nodes, Bulletproof Proxies & Major VPN Hubs (M247, Datacamp/CDN77, etc.)
  '185.220.100.0/22', '185.107.56.0/22', '185.180.220.0/22', '185.206.224.0/22', '198.98.48.0/20',
  '199.195.248.0/21', '209.141.32.0/19', '37.120.128.0/19', '89.187.160.0/19',
  '146.70.0.0/16', '138.199.0.0/18', '143.244.32.0/19',
  // ArvanCloud / Regional Hosting & Datacenters
  '94.101.180.0/22', '185.143.232.0/22', '185.143.236.0/22', '185.208.76.0/22',
  '188.121.96.0/19', '185.105.236.0/22', '185.18.212.0/22', '194.5.176.0/22',
  '194.5.204.0/22', '194.5.208.0/22', '185.97.116.0/22', '185.235.40.0/22',
  // Afranet Datacenter
  '79.175.160.0/19', '185.4.28.0/22', '185.8.172.0/22', '185.44.112.0/22',
  // ParsOnline Datacenter
  '91.98.0.0/16', '91.99.0.0/16', '185.120.220.0/22',
  // Shatel Datacenter
  '85.185.0.0/16', '185.88.152.0/22'
];

/**
 * Offline IPv4 Country Prefix Table (fast 0ms fallback when no CDN header is present).
 * Covers major European/US/Asian clouds and Iranian ISP allocations.
 */
const OFFLINE_COUNTRY_CIDRS: Array<[string, string]> = [
  // Iran (MCI, Irancell, TCI, Rightel, Shatel, Mokhaberat, Asiatech, ParsOnline, ArvanCloud)
  ['2.176.0.0/12', 'IR'], ['5.22.0.0/15', 'IR'], ['5.52.0.0/14', 'IR'], ['5.62.0.0/15', 'IR'],
  ['5.74.0.0/15', 'IR'], ['5.78.0.0/16', 'IR'], ['5.106.0.0/15', 'IR'], ['5.112.0.0/12', 'IR'],
  ['5.120.0.0/13', 'IR'], ['5.127.0.0/16', 'IR'], ['5.160.0.0/16', 'IR'], ['5.190.0.0/15', 'IR'],
  ['5.200.0.0/14', 'IR'], ['5.208.0.0/13', 'IR'], ['5.216.0.0/13', 'IR'], ['5.232.0.0/13', 'IR'],
  ['31.2.128.0/17', 'IR'], ['31.56.0.0/13', 'IR'], ['37.98.0.0/16', 'IR'], ['37.129.0.0/16', 'IR'],
  ['37.137.0.0/16', 'IR'], ['37.148.0.0/16', 'IR'], ['37.156.0.0/15', 'IR'], ['37.202.0.0/15', 'IR'],
  ['37.254.0.0/15', 'IR'], ['46.32.0.0/15', 'IR'], ['46.51.0.0/16', 'IR'], ['46.100.0.0/14', 'IR'],
  ['46.164.0.0/15', 'IR'], ['46.209.0.0/16', 'IR'], ['46.224.0.0/14', 'IR'], ['46.245.0.0/16', 'IR'],
  ['78.38.0.0/15', 'IR'], ['79.127.0.0/16', 'IR'], ['79.175.160.0/19', 'IR'], ['80.191.0.0/16', 'IR'],
  ['81.91.128.0/19', 'IR'], ['85.15.0.0/16', 'IR'], ['85.185.0.0/16', 'IR'], ['86.55.0.0/16', 'IR'],
  ['89.165.0.0/16', 'IR'], ['89.196.0.0/14', 'IR'], ['91.98.0.0/15', 'IR'], ['91.133.128.0/17', 'IR'],
  ['91.245.0.0/16', 'IR'], ['93.110.0.0/15', 'IR'], ['93.118.0.0/15', 'IR'], ['94.101.180.0/22', 'IR'],
  ['94.182.0.0/15', 'IR'], ['95.38.0.0/15', 'IR'], ['95.80.0.0/14', 'IR'], ['109.108.0.0/14', 'IR'],
  ['109.125.128.0/17', 'IR'], ['109.162.128.0/17', 'IR'], ['151.232.0.0/13', 'IR'], ['151.240.0.0/13', 'IR'],
  ['164.138.128.0/18', 'IR'], ['176.102.0.0/16', 'IR'], ['178.131.0.0/16', 'IR'], ['185.143.232.0/21', 'IR'],
  ['188.121.96.0/19', 'IR'], ['188.158.0.0/15', 'IR'], ['188.208.0.0/13', 'IR'], ['188.245.0.0/16', 'IR'],
  ['194.225.0.0/16', 'IR'], ['217.218.0.0/15', 'IR'],
  // Germany (Hetzner, Contabo, Netcup, Deutsche Telekom)
  ['5.9.0.0/16', 'DE'], ['78.46.0.0/15', 'DE'], ['88.198.0.0/16', 'DE'], ['94.130.0.0/16', 'DE'],
  ['116.202.0.0/15', 'DE'], ['136.243.0.0/16', 'DE'], ['138.201.0.0/16', 'DE'], ['144.76.0.0/16', 'DE'],
  ['148.251.0.0/16', 'DE'], ['159.69.0.0/16', 'DE'], ['162.55.0.0/16', 'DE'], ['168.119.0.0/16', 'DE'],
  ['176.9.0.0/16', 'DE'], ['178.63.0.0/16', 'DE'], ['188.40.0.0/16', 'DE'], ['195.201.0.0/16', 'DE'],
  ['213.133.96.0/19', 'DE'], ['213.239.192.0/18', 'DE'],
  // Finland (Hetzner FI)
  ['95.216.0.0/15', 'FI'], ['135.181.0.0/16', 'FI'],
  // France (OVH, Scaleway)
  ['5.39.0.0/16', 'FR'], ['5.135.0.0/16', 'FR'], ['37.59.0.0/16', 'FR'], ['37.187.0.0/16', 'FR'],
  ['46.105.0.0/16', 'FR'], ['51.15.0.0/16', 'FR'], ['51.38.0.0/16', 'FR'], ['51.68.0.0/14', 'FR'],
  ['51.75.0.0/14', 'FR'], ['51.158.0.0/15', 'FR'], ['62.210.0.0/16', 'FR'], ['91.121.0.0/16', 'FR'],
  ['94.23.0.0/16', 'FR'], ['163.172.0.0/16', 'FR'], ['176.31.0.0/16', 'FR'], ['188.165.0.0/16', 'FR'],
  // Netherlands (Leaseweb, DigitalOcean AMS)
  ['85.17.0.0/16', 'NL'], ['95.211.0.0/16', 'NL'], ['145.14.144.0/20', 'NL'], ['178.62.0.0/16', 'NL'],
  ['188.166.0.0/16', 'NL'],
  // United States (AWS, GCP, Azure, DO, Vultr, Linode primary US blocks)
  ['3.0.0.0/9', 'US'], ['18.0.0.0/9', 'US'], ['20.0.0.0/8', 'US'], ['34.64.0.0/10', 'US'],
  ['34.192.0.0/10', 'US'], ['35.184.0.0/13', 'US'], ['35.192.0.0/11', 'US'], ['40.64.0.0/10', 'US'],
  ['45.32.0.0/15', 'US'], ['52.0.0.0/10', 'US'], ['54.0.0.0/8', 'US'], ['104.131.0.0/16', 'US'],
  ['104.196.0.0/14', 'US'], ['104.248.0.0/16', 'US'], ['138.68.0.0/16', 'US'], ['159.65.0.0/16', 'US'],
  ['172.217.0.0/16', 'US'], ['173.194.0.0/16', 'US']
];

interface GeoRange {
  start: number;
  end: number;
  country: string;
}

const GEO_CACHE_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const GEO_CACHE_MAX = 10000;

export class IpIntelligence {
  private static ranges: Array<[number, number]> = [];
  private static geoRanges: GeoRange[] = [];
  private static initialized = false;
  private static geoCache = new Map<string, { country: string; expiresAt: number }>();

  private static init(): void {
    if (this.initialized) return;
    this.ranges = compileRanges(UNIVERSAL_DATACENTER_CIDRS);
    const compiledGeo: GeoRange[] = [];
    for (const [cidr, country] of OFFLINE_COUNTRY_CIDRS) {
      const r = cidrToRange(cidr);
      if (r) compiledGeo.push({ start: r[0], end: r[1], country });
    }
    compiledGeo.sort((a, b) => (a.start !== b.start ? a.start - b.start : (a.end - a.start) - (b.end - b.start)));
    this.geoRanges = compiledGeo;
    this.initialized = true;
  }

  static isPrivateIp(ip: string): boolean {
    if (!ip || typeof ip !== 'string') return true;
    let normalized = ip.trim();
    if (normalized === '127.0.0.1' || normalized === '::1' || normalized === 'localhost') return true;
    if (normalized.startsWith('::ffff:')) normalized = normalized.substring(7);
    if (normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('fe80:')) return true;

    const intVal = ipToInt(normalized);
    if (intVal === 0) return !normalized.includes(':');

    if ((intVal >>> 24) === 10) return true;        // 10.0.0.0/8
    if ((intVal >>> 20) === 0xac1) return true;     // 172.16.0.0/12
    if ((intVal >>> 16) === 0xc0a8) return true;    // 192.168.0.0/16
    if ((intVal >>> 24) === 127) return true;       // 127.0.0.0/8
    if ((intVal >>> 16) === 0xa9fe) return true;    // 169.254.0.0/16
    return false;
  }

  static isDatacenterIp(ip: string, customCidrs?: string[], allowCidrs?: string[]): boolean {
    if (this.isPrivateIp(ip)) return false;
    const target = ipToInt(ip);
    if (target === 0) return false;

    if (allowCidrs && allowCidrs.length > 0 && inRanges(target, compileRanges(allowCidrs))) {
      return false;
    }

    this.init();
    if (inRanges(target, this.ranges)) return true;
    if (customCidrs && customCidrs.length > 0 && inRanges(target, compileRanges(customCidrs))) {
      return true;
    }
    return false;
  }

  /**
   * Extract a valid 2-letter ISO country code from common CDN / proxy / GeoIP headers.
   */
  static extractCountryFromHeaders(headers?: Record<string, string | string[] | undefined>): string | undefined {
    if (!headers || typeof headers !== 'object') return undefined;
    const candidateKeys = [
      'cf-ipcountry',
      'x-arvan-country',
      'x-country-code',
      'x-geoip-country',
      'x-geo-country',
      'cloudfront-viewer-country',
      'fastly-geoip-country-code',
      'x-appengine-country',
      'geoip-country-code'
    ];
    for (const key of candidateKeys) {
      const raw = headers[key] ?? headers[key.toUpperCase()];
      const val = Array.isArray(raw) ? raw[0] : raw;
      if (typeof val === 'string') {
        const clean = val.trim().toUpperCase();
        if (/^[A-Z]{2}$/.test(clean) && clean !== 'XX' && clean !== 'T1') {
          return clean;
        }
      }
    }
    return undefined;
  }

  /**
   * Instant offline ISO-2 country resolution using built-in CIDR prefixes and in-memory /24 cache.
   */
  static lookupCountryOffline(ip: string): string {
    if (this.isPrivateIp(ip)) return 'LOCAL';
    const target = ipToInt(ip);
    if (target === 0) return 'UNKNOWN';

    const prefixKey = `${(target >>> 24) & 255}.${(target >>> 16) & 255}.${(target >>> 8) & 255}.0/24`;
    const cached = this.geoCache.get(prefixKey);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.country;
    }

    this.init();
    // Pick most-specific matching range if multiple overlap
    let best: GeoRange | null = null;
    for (const range of this.geoRanges) {
      if (target >= range.start && target <= range.end) {
        if (!best || (range.end - range.start) < (best.end - best.start)) {
          best = range;
        }
      }
    }
    return best ? best.country : 'UNKNOWN';
  }

  /**
   * Optional async GeoIP lookup (cached per /24 subnet for 30 days) with strict timeout.
   */
  static async resolveCountryAsync(ip: string, countryHeader?: string, timeoutMs = 800): Promise<string> {
    if (this.isPrivateIp(ip)) return 'LOCAL';
    const cleanHeader = typeof countryHeader === 'string' ? countryHeader.trim().toUpperCase() : '';
    if (/^[A-Z]{2}$/.test(cleanHeader) && cleanHeader !== 'XX' && cleanHeader !== 'T1') {
      return cleanHeader;
    }

    const offline = this.lookupCountryOffline(ip);
    if (offline !== 'UNKNOWN') return offline;

    const target = ipToInt(ip);
    if (target === 0 || typeof fetch !== 'function') return 'UNKNOWN';

    const prefixKey = `${(target >>> 24) & 255}.${(target >>> 16) & 255}.${(target >>> 8) & 255}.0/24`;
    const normalizedIp = ip.startsWith('::ffff:') ? ip.substring(7) : ip.trim();

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), Math.max(200, timeoutMs));
      try {
        const res = await fetch(`https://ipwho.is/${encodeURIComponent(normalizedIp)}?fields=success,country_code`, {
          signal: controller.signal,
          headers: { Accept: 'application/json' }
        });
        if (res.ok) {
          const data = (await res.json()) as { success?: boolean; country_code?: string };
          const code = typeof data?.country_code === 'string' ? data.country_code.trim().toUpperCase() : '';
          if (data?.success && /^[A-Z]{2}$/.test(code)) {
            if (this.geoCache.size >= GEO_CACHE_MAX) {
              this.geoCache.clear();
            }
            this.geoCache.set(prefixKey, { country: code, expiresAt: Date.now() + GEO_CACHE_TTL_MS });
            return code;
          }
        }
      } finally {
        clearTimeout(timer);
      }
    } catch {
      // Fail open on GeoIP network errors
    }

    return 'UNKNOWN';
  }

  static assess(
    ip: string,
    options?: {
      allowDatacenters?: boolean;
      blockedCountries?: string[];
      countryHeader?: string;
      customDatacenterCidrs?: string[];
      allowCidrs?: string[];
    }
  ): IpAssessment {
    if (this.isPrivateIp(ip)) {
      return {
        ip,
        country: 'LOCAL',
        isPrivate: true,
        isDatacenter: false,
        isTorOrProxy: false,
        isResidential: true,
        isAllowed: true
      };
    }

    const rawHeader = (options?.countryHeader || '').trim().toUpperCase();
    const country =
      /^[A-Z]{2}$/.test(rawHeader) && rawHeader !== 'XX' && rawHeader !== 'T1'
        ? rawHeader
        : this.lookupCountryOffline(ip);

    const blocked = (options?.blockedCountries || []).map((c) => c.trim().toUpperCase());

    if (blocked.length > 0 && blocked.includes(country)) {
      return {
        ip,
        country,
        isPrivate: false,
        isDatacenter: false,
        isTorOrProxy: false,
        isResidential: true,
        isAllowed: false,
        reason: 'BLOCKED_COUNTRY',
        message: 'Access from your country is restricted by site policy.'
      };
    }

    const isDatacenter = this.isDatacenterIp(ip, options?.customDatacenterCidrs, options?.allowCidrs);

    if (isDatacenter && !options?.allowDatacenters) {
      return {
        ip,
        country,
        isPrivate: false,
        isDatacenter: true,
        isTorOrProxy: true,
        isResidential: false,
        isAllowed: false,
        reason: 'DATACENTER_PROXY_DETECTED',
        message: 'Please disable your VPN, proxy, or hosting relay to continue.'
      };
    }

    return {
      ip,
      country,
      isPrivate: false,
      isDatacenter,
      isTorOrProxy: false,
      isResidential: !isDatacenter,
      isAllowed: true
    };
  }
}
