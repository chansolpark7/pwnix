import { createElement, type FunctionComponent } from 'react';
import { ErrorBoundary } from '../components/ErrorBoundary';
import type { IDockviewPanelProps } from 'dockview-react';
import type { PanelId } from '../dock';
import RunsPanel from './Runs';
import TracePanel from './Trace';
import RegistersPanel from './Registers';
import MemoryPanel from './Memory';
import StackPanel from './Stack';
import IOPanel from './IO';
import SearchPanel from './Search';
import FlowPanel from './Flow';
import HeapPanel from './Heap';
import StructsPanel from './Structs';
import ComparePanel from './Compare';
import EventsPanel from './Events';
import FilesPanel from './Files';
import StringsPanel from './Strings';
import KeysPanel from './Keys';
import SourcePanel from './Source';
import AssemblyPanel from './Assembly';
import BreakpointsPanel from './Breakpoints';
import VariablesPanel from './Variables';

const RAW: Record<PanelId, FunctionComponent<IDockviewPanelProps>> = {
  runs: RunsPanel, trace: TracePanel, registers: RegistersPanel, memory: MemoryPanel, stack: StackPanel,
  io: IOPanel, search: SearchPanel, flow: FlowPanel, heap: HeapPanel, structs: StructsPanel,
  compare: ComparePanel, events: EventsPanel, files: FilesPanel, strings: StringsPanel, keys: KeysPanel, source: SourcePanel,
  asm: AssemblyPanel, breakpoints: BreakpointsPanel, variables: VariablesPanel,
};

/** Every panel behind its own error boundary: one panel's render error shows in that panel only. */
export const PANELS = Object.fromEntries(Object.entries(RAW).map(([id, P]) => {
  const Wrapped: FunctionComponent<IDockviewPanelProps> = (props) =>
    createElement(ErrorBoundary, { name: props.api.title ?? id }, createElement(P, props));
  Wrapped.displayName = `Panel(${id})`;
  return [id, Wrapped];
})) as Record<PanelId, FunctionComponent<IDockviewPanelProps>>;
