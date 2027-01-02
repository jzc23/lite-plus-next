import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  useReactFlow,
  type EdgeProps,
} from '@xyflow/react';
import { useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react';
import { cn } from '@/lib/utils';
import type { TopologyEdgeData } from './graphBuilder';

const TONE_COLOR: Record<TopologyEdgeData['tone'], string> = {
  green: '#22c55e',
  cyan: '#06b6d4',
  amber: '#f59e0b',
  blue: '#3b82f6',
  violet: '#a78bfa',
  pink: '#f472b6',
};

export function TopologyEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
  selected,
}: EdgeProps) {
  const { getZoom } = useReactFlow();
  const d = (data ?? {
    category: 'routing',
    tone: 'blue',
    label: '',
  }) as TopologyEdgeData;

  const [hovered, setHovered] = useState(false);
  const [draggingOffset, setDraggingOffset] = useState<{ dx: number; dy: number } | null>(null);

  const activeOffset = draggingOffset ?? d.bendOffset ?? null;
  const hasOffset = Boolean(
    activeOffset && (Math.abs(activeOffset.dx) > 1 || Math.abs(activeOffset.dy) > 1),
  );

  const [defaultPath, defaultLabelX, defaultLabelY] = getBezierPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
  });

  let edgePath = defaultPath;
  let labelX = defaultLabelX;
  let labelY = defaultLabelY;

  if (hasOffset && activeOffset) {
    const px = defaultLabelX + activeOffset.dx;
    const py = defaultLabelY + activeOffset.dy;
    const ctrlX = 2 * px - 0.5 * (sourceX + targetX);
    const ctrlY = 2 * py - 0.5 * (sourceY + targetY);
    edgePath = `M ${sourceX},${sourceY} Q ${ctrlX},${ctrlY} ${targetX},${targetY}`;
    labelX = px;
    labelY = py;
  }

  const stroke = TONE_COLOR[d.tone] ?? TONE_COLOR.blue;
  const isSelected = Boolean(selected || d.isSelected);
  const isActive = hovered || isSelected || Boolean(draggingOffset) || Boolean(d.traceHit);
  const strokeWidth = d.traceHit ? 4.5 : isSelected ? 4.2 : isActive ? 3.8 : 3;
  const latency = d.latency;
  const showText = !d.hideLatency && !d.dimmed && (Boolean(latency) || isActive);

  const latencyText = (() => {
    if (!latency) return '测延迟';
    if (latency.status === 'loading') {
      return '测速中...';
    }
    if (latency.status === 'error' || latency.rttMs === null) return '超时';
    if (latency.rttMs < 1) return '<1';
    return String(Math.round(latency.rttMs));
  })();

  const textTooltip = (() => {
    if (latency?.status === 'loading') return '正在测试延迟...';
    if (latency?.detail) return `${latency.detail} · 点击延迟数字重新测试`;
    return '点击延迟数字重新测试（选中线条可点击删除或按 Delete）';
  })();

  const dragCleanupRef = useRef<(() => void) | null>(null);
  useEffect(() => () => dragCleanupRef.current?.(), []);

  const startWireInteraction = (
    e: ReactPointerEvent<HTMLElement | SVGPathElement>,
    clickAction: 'select' | 'probe',
  ) => {
    e.stopPropagation();
    dragCleanupRef.current?.();
    const startX = e.clientX;
    const startY = e.clientY;
    const dragThreshold = e.pointerType === 'touch' ? 8 : 4;
    const baseDx = d.bendOffset?.dx ?? 0;
    const baseDy = d.bendOffset?.dy ?? 0;
    const zoom = Math.max(getZoom(), 0.2);

    let moved = false;
    let latest = { dx: baseDx, dy: baseDy };

    const cleanup = () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      window.removeEventListener('pointercancel', onCancel);
      if (dragCleanupRef.current === cleanup) {
        dragCleanupRef.current = null;
      }
    };

    const onMove = (ev: PointerEvent) => {
      const rawX = ev.clientX - startX;
      const rawY = ev.clientY - startY;
      if (!moved && Math.hypot(rawX, rawY) < dragThreshold) return;
      moved = true;
      latest = {
        dx: Math.round(baseDx + rawX / zoom),
        dy: Math.round(baseDy + rawY / zoom),
      };
      setDraggingOffset(latest);
    };

    const onUp = () => {
      cleanup();
      if (moved) {
        d.onChangeBend?.(id, latest);
      } else if (clickAction === 'probe') {
        d.onProbeLatency?.(id);
      } else {
        d.onSelect?.(id);
      }
      setDraggingOffset(null);
    };

    const onCancel = () => {
      cleanup();
      setDraggingOffset(null);
    };

    dragCleanupRef.current = cleanup;
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    window.addEventListener('pointercancel', onCancel);
  };

  const showOverlay = showText || (isSelected && !d.dimmed && Boolean(d.onDelete));

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        interactionWidth={0}
        style={{
          stroke,
          strokeWidth,
          strokeLinecap: 'round',
          opacity: d.dimmed ? 0.14 : 1,
          strokeDasharray: d.dashed ? '9 9' : '12 6',
          filter:
            d.traceHit || isSelected || hovered
              ? `drop-shadow(0 0 ${isSelected ? 8 : 6}px ${stroke})`
              : undefined,
        }}
        className={cn(
          d.traceHit
            ? 'animate-[dashflow_0.65s_linear_infinite]'
            : 'animate-[dashflow_1.15s_linear_infinite]',
        )}
      />
      {/* Wide transparent hover, tap/click-to-select & drag-to-bend hit area */}
      <path
        d={edgePath}
        fill="none"
        stroke="transparent"
        strokeWidth={26}
        className="react-flow__edge-interaction cursor-pointer active:cursor-grabbing"
        onMouseEnter={() => setHovered(true)}
        onMouseLeave={() => setHovered(false)}
        onPointerDown={(e) => startWireInteraction(e, 'select')}
        onDoubleClick={(e) => {
          e.stopPropagation();
          if (hasOffset) d.onChangeBend?.(id, null);
        }}
      />
      {showOverlay && (
        <EdgeLabelRenderer>
          <div
            onMouseEnter={() => setHovered(true)}
            onMouseLeave={() => setHovered(false)}
            style={{
              position: 'absolute',
              transform: `translate(-50%, -100%) translate(${labelX}px,${labelY - 6}px)`,
              pointerEvents: 'all',
              zIndex: isActive ? 45 : 30,
            }}
            className="nodrag nopan flex items-center gap-1"
          >
            {showText && (
              <span
                onPointerDown={(e) => startWireInteraction(e, 'probe')}
                title={textTooltip}
                className="px-1 py-0.5 font-mono text-[11px] font-semibold leading-none text-black dark:text-white whitespace-nowrap tabular-nums cursor-pointer select-none transition-transform hover:scale-110"
              >
                {latencyText}
              </span>
            )}
            {isSelected && !d.dimmed && d.onDelete && (
              <button
                type="button"
                onPointerDown={(e) => e.stopPropagation()}
                onClick={(e) => {
                  e.stopPropagation();
                  d.onDelete?.(id);
                }}
                title="删除此连线"
                aria-label="删除此连线"
                className="inline-flex h-5 w-5 items-center justify-center rounded-full bg-rose-500 text-white shadow-md transition hover:bg-rose-600 active:scale-95"
              >
                <span className="text-[12px] font-bold leading-none">×</span>
              </button>
            )}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

export const TOPOLOGY_EDGE_TYPES = {
  topology: TopologyEdge,
};
