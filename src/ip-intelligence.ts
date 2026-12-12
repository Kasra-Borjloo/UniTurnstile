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
  // Google Cloud
  '34.64.0.0/10', '35.184.0.0/13', '35.192.0.0/11', '35.224.0.0/12', '35.240.0.0/13',
  '104.196.0.0/14', '130.211.0.0/16', '172.217.0.0/16', '173.194.0.0/16',
  // DigitalOcean
  '104.131.0.0/16', '104.248.0.0/16', '138.68.0.0/16', '138.197.0.0/16', '142.93.0.0/16',
  '157.230.0.0/16', '159.65.0.0/16', '159.89.0.0/16', '159.203.0.0/16', '165.22.0.0/16',
  '165.227.0.0/16', '167.71.0.0/16', '167.99.0.0/16', '178.62.0.0/16', '188.166.0.0/16',
  // Hetzner
  '5.9.0.0/16', '78.46.0.0/15', '88.198.0.0/16', '94.130.0.0/16', '95.216.0.0/15',
  '116.202.0.0/15', '128.140.0.0/15', '135.181.0.0/16', '136.243.0.0/16', '138.201.0.0/16',
  '142.132.0.0/16', '144.76.0.0/16', '148.251.0.0/16', '159.69.0.0/16', '162.55.0.0/16',
  // OVH
  '51.68.0.0/14', '51.75.0.0/14', '51.83.0.0/14', '51.89.0.0/16', '51.91.0.0/16',
  '54.36.0.0/14', '137.74.0.0/16', '141.94.0.0/15', '144.217.0.0/16', '145.239.0.0/16',
  // Linode / Akamai
  '45.33.0.0/16', '45.56.64.0/18', '45.79.0.0/16', '66.175.208.0/20', '66.228.32.0/19',
  '172.104.0.0/15', '173.230.128.0/19', '173.255.192.0/18', '198.58.96.0/19',
  // Oracle Cloud
  '129.146.0.0/15', '129.150.0.0/15', '130.35.0.0/16', '132.145.0.0/16', '138.1.0.0/16',
  '140.238.0.0/15', '141.144.0.0/14', '144.24.0.0/16', '150.136.0.0/16', '152.67.0.0/16',
  // Vultr / Choopa
  '45.32.0.0/16', '45.63.0.0/16', '45.76.0.0/15', '66.42.32.0/19', '108.61.0.0/16',
  '149.28.0.0/16', '207.246.64.0/18', '216.238.64.0/18',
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

export class IpIntelligence {
  private static ranges: Array<[number, number]> = [];
  private static initialized = false;

  private static init(): void {
    if (this.initialized) return;
    this.ranges = compileRanges(UNIVERSAL_DATACENTER_CIDRS);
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

    const country = (options?.countryHeader || 'UNKNOWN').trim().toUpperCase();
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
