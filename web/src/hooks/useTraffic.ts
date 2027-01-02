import { useQuery } from '@tanstack/react-query'
import { responseError } from '../lib/api'
import type { TCPStreamDetail, TCPStreamPage, TrafficDetail, TrafficPage } from '../lib/types'

async function fetchJSON<T>(url: string, signal?: AbortSignal): Promise<T> {
  const res = await fetch(url, { signal })
  if (!res.ok) throw await responseError(res)
  return res.json() as Promise<T>
}

export interface TrafficFilters {
  host: string
  method: string
  status: string
  query: string
  body: string
  respMin: string
  respMax: string
  /** Local times, as a datetime-local input has them. */
  since: string
  until: string
  identity: string
  tag: string
  sort: string
  order: 'asc' | 'desc' | ''
  page: number
  size: number
}

// A value that is no time goes as it is, for the server to refuse.
function utcTime(local: string) {
  const time = new Date(local)
  return Number.isNaN(time.getTime()) ? local : time.toISOString()
}

export function useTraffic(filters: TrafficFilters) {
  const params = new URLSearchParams()
  if (filters.host) params.set('host', filters.host)
  if (filters.method) params.set('method', filters.method)
  if (filters.status) params.set('status', filters.status)
  if (filters.query) params.set('q', filters.query)
  if (filters.body) params.set('body', filters.body)
  if (filters.respMin) params.set('resp_min', filters.respMin)
  if (filters.respMax) params.set('resp_max', filters.respMax)
  if (filters.since) params.set('since', utcTime(filters.since))
  if (filters.until) params.set('until', utcTime(filters.until))
  if (filters.identity) params.set('identity', filters.identity)
  if (filters.tag) params.set('tag', filters.tag)
  if (filters.sort) params.set('sort', filters.sort)
  if (filters.order) params.set('order', filters.order)
  params.set('page', String(filters.page))
  params.set('size', String(filters.size))

  return useQuery({
    queryKey: ['traffic', filters],
    queryFn: ({ signal }) => fetchJSON<TrafficPage>(`/api/traffic?${params}`, signal),
    staleTime: 10_000,
  })
}

export function useTrafficDetail(id: string | null) {
  return useQuery({
    queryKey: ['traffic', 'detail', id],
    queryFn: () => fetchJSON<TrafficDetail>(`/api/traffic/${id}`),
    enabled: id !== null,
    staleTime: 60_000,
  })
}

export interface TCPStreamFilters {
  host: string
  port: string
  identity: string
  tag: string
  page: number
  size: number
}

export function useTCPStreams(filters: TCPStreamFilters) {
  const params = new URLSearchParams()
  if (filters.host) params.set('host', filters.host)
  if (filters.port) params.set('port', filters.port)
  if (filters.identity) params.set('identity', filters.identity)
  if (filters.tag) params.set('tag', filters.tag)
  params.set('page', String(filters.page))
  params.set('size', String(filters.size))

  return useQuery({
    queryKey: ['traffic', 'streams', filters],
    queryFn: () => fetchJSON<TCPStreamPage>(`/api/traffic/streams?${params}`),
    staleTime: 10_000,
  })
}

export function useTCPStream(id: string | null) {
  return useQuery({
    queryKey: ['traffic', 'stream', id],
    queryFn: () => fetchJSON<TCPStreamDetail>(`/api/traffic/streams/${id}`),
    enabled: id !== null,
    staleTime: 60_000,
  })
}

export type StreamDirection = 'c2s' | 's2c'

export function useTCPStreamData(id: string, direction: StreamDirection, offset: number, limit: number, enabled: boolean) {
  return useQuery({
    queryKey: ['tcp-stream-data', id, direction, offset, limit],
    queryFn: async () => {
      const res = await fetch(`/api/traffic/streams/${id}/data?direction=${direction}&offset=${offset}&limit=${limit}`)
      if (!res.ok) throw new Error(`${res.status} ${res.statusText}`)
      return new Uint8Array(await res.arrayBuffer())
    },
    enabled,
    staleTime: Infinity,
  })
}
