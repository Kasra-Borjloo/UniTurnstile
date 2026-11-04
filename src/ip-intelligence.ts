import { IpAssessment } from './types';

// Convert IPv4 to 32-bit unsigned integer
export function ipToInt(ip: string): number {
  if (!ip) return 0;
  if (ip.startsWith('::ffff:')) {
    ip = ip.substring(7);
  }
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return 0;
  const a = parseInt(parts[0], 10);
  const b = parseInt(parts[1], 10);
  const c = parseInt(parts[2], 10);
  const d = parseInt(parts[3], 10);
  if (isNaN(a) || isNaN(b) || isNaN(c) || isNaN(d) || a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) {
    return 0;
  }
  return ((a << 24) >>> 0) + (b << 16) + (c << 8) + d;
}

// Convert CIDR notation to [startInt, endInt]
export function cidrToRange(cidr: string): [number, number] {
  const [baseIp, maskStr] = cidr.trim().split('/');
  const mask = parseInt(maskStr, 10);
  const baseInt = ipToInt(baseIp);
  const netmask = mask === 0 ? 0 : (~0 << (32 - mask)) >>> 0;
  const start = (baseInt & netmask) >>> 0;
  const count = mask === 32 ? 1 : Math.pow(2, 32 - mask);
  const end = (start + count - 1) >>> 0;
  return [start, end];
}

/**
 * Universal Datacenter, Cloud, Hosting & Proxy CIDRs
 * Covers global clouds (AWS, GCP, Azure, DO, Hetzner, OVH, Oracle)
 * and regional/domestic datacenters (ArvanCloud, Afranet, ParsOnline DC, etc.)
 * Strictly treats ALL datacenter infrastructure equally without geographic exemption.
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
  // ArvanCloud / Iranian Hosting & Datacenters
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
    const r: Array<[number, number]> = [];
    for (const cidr of UNIVERSAL_DATACENTER_CIDRS) {
      r.push(cidrToRange(cidr));
    }
    r.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    this.ranges = r;
    this.initialized = true;
  }

  static isPrivateIp(ip: string): boolean {
    if (!ip) return true;
    if (ip === '127.0.0.1' || ip === '::1' || ip === 'localhost') return true;
    if (ip.startsWith('::ffff:')) ip = ip.substring(7);

    const intVal = ipToInt(ip);
    if (intVal === 0) return true;

    // 10.0.0.0/8
    if ((intVal >>> 24) === 10) return true;
    // 172.16.0.0/12
    if ((intVal >>> 20) === 0xac1) return true;
    // 192.168.0.0/16
    if ((intVal >>> 16) === 0xc0a8) return true;
    // 127.0.0.0/8
    if ((intVal >>> 24) === 127) return true;
    // 169.254.0.0/16
    if ((intVal >>> 16) === 0xa9fe) return true;

    return false;
  }

  static isDatacenterIp(ip: string): boolean {
    if (this.isPrivateIp(ip)) return false;
    this.init();

    const target = ipToInt(ip);
    for (const [start, end] of this.ranges) {
      if (target >= start && target <= end) {
        return true;
      }
    }
    return false;
  }

  static assess(ip: string, options?: { allowDatacenters?: boolean; blockedCountries?: string[]; countryHeader?: string }): IpAssessment {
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

    const country = (options?.countryHeader || 'UNKNOWN').toUpperCase();

    if (options?.blockedCountries && options.blockedCountries.includes(country)) {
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

    const isDatacenter = this.isDatacenterIp(ip);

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
      isDatacenter: false,
      isTorOrProxy: false,
      isResidential: true,
      isAllowed: true
    };
  }
}
