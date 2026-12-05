import { Radio } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import { Area, AreaChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api } from '../api'
import { axisProps, colors, tooltipProps } from '../chartTheme'
import { formatRate } from '../format'
import StatCard from './StatCard'
import '../pages/LiveNetwork.css'

const KEEP = 200
const SECONDS = 60
const ROWS = 12

function clock(seconds) {
  return new Date(seconds * 1000).toLocaleTimeString('en-GB')
}

function perSecond(packets, mac, now) {
  const points = []
  for (let back = SECONDS - 1; back >= 0; back--) {
    points.push({ second: -back, download: 0, upload: 0 })
  }
  for (const packet of packets) {
    const index = SECONDS - 1 - (Math.floor(now) - Math.floor(packet.time))
    if (index < 0 || index >= SECONDS) continue
    if (packet.destination_mac === mac) points[index].download += packet.length
    if (packet.source_mac === mac) points[index].upload += packet.length
  }
  return points
}

function average(points, key) {
  const last = points.slice(-6, -1)
  return last.reduce((total, point) => total + point[key], 0) / last.length
}

export default function DeviceLive({ mac }) {
  const [live, setLive] = useState({ mode: null, now: 0, packets: [] })
  const [error, setError] = useState('')
  const lastPacket = useRef(0)

  useEffect(() => {
    async function load() {
      try {
        const data = await api('/api/live?after=' + lastPacket.current + '&mac=' + encodeURIComponent(mac))
        const restarted = data.last < lastPacket.current
        lastPacket.current = data.last
        setLive((old) => ({
          mode: data.mode,
          now: data.now,
          packets: [...(restarted ? [] : old.packets), ...data.packets].slice(-KEEP),
        }))
        setError('')
      } catch (err) {
        setError(err.message)
      }
    }

    const first = setTimeout(load, 0)
    const timer = setInterval(load, 1000)
    return () => {
      clearTimeout(first)
      clearInterval(timer)
    }
  }, [mac])

  const points = perSecond(live.packets, mac, live.now)
  const recent = live.packets.filter((packet) => packet.time > live.now - SECONDS)
  const rows = [...live.packets].reverse().slice(0, ROWS)

  return (
    <section className="panel">
      <div className="device-section-head">
        <h2><Radio size={17} aria-hidden="true" /> Live traffic</h2>
        {live.mode === 'protect' && <span className="status online"><span className="dot" />INDS is ON, packets are inspected</span>}
        {live.mode === 'watch' && <span className="status"><span className="dot" />Watching without INDS</span>}
        {live.mode === 'off' && <span className="muted small">No capture running</span>}
      </div>
      {error && <p className="error">{error}</p>}

      {live.mode === 'off' ? (
        <p className="muted">
          Nothing is captured while INDS is off. Turn monitoring on, or start a watch on the <Link to="/live">Live Network</Link> page.
        </p>
      ) : (
        <>
          <div className="device-metrics">
            <StatCard label="Download now" value={formatRate(average(points, 'download'))} note="average of the last 5 seconds" />
            <StatCard label="Upload now" value={formatRate(average(points, 'upload'))} note="average of the last 5 seconds" />
            <StatCard label="Packets in the last 60 s" value={recent.length} note="sent and received" />
          </div>

          <div className="device-chart">
            <ResponsiveContainer width="100%" height={200}>
              <AreaChart data={points} margin={{ top: 10, right: 12, left: 4, bottom: 0 }}>
                <CartesianGrid vertical={false} stroke={colors.grid} />
                <XAxis dataKey="second" tickFormatter={(value) => value + 's'} interval={9} {...axisProps} />
                <YAxis tickFormatter={formatRate} width={80} {...axisProps} />
                <Tooltip {...tooltipProps} labelFormatter={(value) => value + ' s'} formatter={formatRate} />
                <Legend iconType="plainline" />
                <Area dataKey="download" name="Download" stroke={colors.download} fill={colors.download} fillOpacity={0.2}
                  strokeWidth={2} isAnimationActive={false} />
                <Area dataKey="upload" name="Upload" stroke={colors.upload} fill={colors.upload} fillOpacity={0.2}
                  strokeWidth={2} isAnimationActive={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>

          <div className="packet-box device-live-box">
            <table className="packet-table mono">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Direction</th>
                  <th>Other side</th>
                  <th>Protocol</th>
                  <th>Length</th>
                  <th>Info</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((packet) => {
                  const outgoing = packet.source_mac === mac
                  return (
                    <tr key={packet.number} className={'proto-' + packet.protocol.toLowerCase() + (packet.dropped ? ' dropped' : '')}>
                      <td>{clock(packet.time)}</td>
                      <td>{outgoing ? 'Out' : 'In'}</td>
                      <td>{outgoing ? packet.destination_ip : packet.source_ip}</td>
                      <td>{packet.protocol}</td>
                      <td>{packet.length}</td>
                      <td>
                        {packet.dropped && <span className="tag dropped">DROPPED</span>}
                        {packet.incident_id && <span className="tag incident">#{packet.incident_id}</span>}
                        {packet.info}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
            {rows.length === 0 && <p className="muted live-hint">Waiting for packets from this device...</p>}
          </div>
        </>
      )}
    </section>
  )
}
