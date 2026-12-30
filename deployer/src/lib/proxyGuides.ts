import type { ProxyMode } from './types';

export interface ProxyGuideCard {
  id: string;
  title: string;
  summary: string;
  items: { label: string; value: string }[];
  nginxSnippet?: string;
}

export function buildProxyGuides(
  mode: ProxyMode,
  publicUrl: string,
  bindPort: number,
  gatewayContainer: string,
  proxyNetwork: string,
): ProxyGuideCard[] {
  const domain = publicUrl.replace(/^https?:\/\//i, '').split('/')[0]?.split(':')[0] || 'chat.yourdomain.com';
  const targetLocal = `http://127.0.0.1:${bindPort}`;

  if (mode === 'auto_caddy') {
    return [
      {
        id: 'caddy',
        title: '内置自动 HTTPS 核对清单',
        summary: '已自动配置 Caddy 反向代理，首次打开域名请等待约 15–30 秒完成证书签发。',
        items: [
          { label: 'DNS 解析', value: `确保 ${domain} 的 A 记录已指向服务器公网 IP` },
          { label: '安全组端口', value: '云厂商控制台放行 TCP 80 与 TCP 443（无需放行 6088）' },
          { label: 'Cloudflare 用户', value: '首次签发证书时请将 DNS 记录先设为仅 DNS（灰色云朵）' },
        ],
      },
    ];
  }

  if (mode === 'lan_direct') {
    return [
      {
        id: 'lan',
        title: '局域网直连提示',
        summary: '网关已绑定到你指定的内网网卡，同一局域网设备可直接打开，未向公网暴露。',
        items: [
          { label: '访问地址', value: publicUrl },
          { label: '防火墙提示', value: `请确保局域网设备可访问本机 TCP ${bindPort} 端口` },
        ],
      },
    ];
  }

  if (mode === 'docker_proxy_net') {
    return [
      {
        id: 'npm',
        title: 'Nginx Proxy Manager / 容器反代填写对照',
        summary: `网关已加入外部网络 ${proxyNetwork}，请在反代面板按下面 4 项填写：`,
        items: [
          { label: 'Domain Names', value: domain },
          { label: 'Scheme', value: 'http' },
          { label: 'Forward Hostname / IP', value: gatewayContainer },
          { label: 'Forward Port', value: '6088（务必开启 WebSockets Support 并配置 SSL）' },
        ],
      },
    ];
  }

  return [
    {
      id: 'panel',
      title: '1Panel / 宝塔面板填写对照',
      summary: '网关仅监听本机回环地址，请在本机面板新建站点并开启 WebSocket：',
      items: [
        { label: '主域名', value: domain },
        { label: '代理目标 URL', value: targetLocal },
        { label: 'WebSocket', value: '必须开启（1Panel/宝塔默认已包含 Upgrade 头）' },
        { label: 'HTTPS 证书', value: '在面板站点内开启 HTTPS（ACME / Let’s Encrypt）' },
      ],
    },
    {
      id: 'cf-tunnel',
      title: 'Cloudflare Tunnel 填写对照',
      summary: '无需公网 IP 与 80/443 端口：',
      items: [
        { label: 'Subdomain / Domain', value: domain },
        { label: 'Service Type', value: 'HTTP' },
        { label: 'URL', value: `127.0.0.1:${bindPort}` },
      ],
    },
    {
      id: 'nginx',
      title: '原生 Nginx 参考片段',
      summary: '如手写 Nginx 配置，请包含以下 WebSocket 转发头：',
      items: [],
      nginxSnippet: `location / {\n    proxy_pass ${targetLocal};\n    proxy_http_version 1.1;\n    proxy_set_header Host $host;\n    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n    proxy_set_header X-Forwarded-Proto $scheme;\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection "upgrade";\n    proxy_read_timeout 3600s;\n}`,
    },
  ];
}
