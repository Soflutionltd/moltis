import { invoke } from '@tauri-apps/api/core';

export type ServiceStatus = {
  running: boolean;
  pid: number | null;
  url: string;
  lastError: string | null;
};

export function getStatus(): Promise<ServiceStatus> {
  return invoke<ServiceStatus>('get_status');
}

export function startService(): Promise<ServiceStatus> {
  return invoke<ServiceStatus>('start_service');
}

export function stopService(): Promise<ServiceStatus> {
  return invoke<ServiceStatus>('stop_service');
}

export function restartService(): Promise<ServiceStatus> {
  return invoke<ServiceStatus>('restart_service');
}

export function openMoltisUi(): Promise<void> {
  return invoke<void>('open_moltis_ui');
}
