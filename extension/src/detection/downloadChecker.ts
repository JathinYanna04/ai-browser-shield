import { hostnameOf } from '../shared/url'

const EXECUTABLE = new Set(['exe', 'bat', 'cmd', 'scr', 'pif', 'vbs', 'js', 'jar', 'msi', 'ps1', 'hta', 'wsf', 'com', 'reg'])
const CONTAINER = new Set(['zip', 'rar', '7z', 'dmg', 'pkg', 'deb', 'apk', 'iso'])
const EXECUTABLE_MIME = /x-msdownload|x-msdos-program|x-dosexec|x-executable|x-msi|x-sh\b|java-archive/i
const DISGUISE = /\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp[34])\.[a-z0-9]+$/i

export interface DownloadRisk {
  level: 'safe' | 'medium' | 'high'
  reason: string
}

export const extensionOf = (filename: string): string => /\.([a-z0-9]+)$/i.exec(filename)?.[1].toLowerCase() ?? ''

export function checkDownload(filename: string, mimeType: string, sourceUrl: string): DownloadRisk {
  const ext = extensionOf(filename)

  if (EXECUTABLE.has(ext)) {
    return DISGUISE.test(filename)
      ? { level: 'high', reason: `This is a program (.${ext}) with a name made to look like a document` }
      : { level: 'high', reason: `Programs and scripts (.${ext}) can run code on your computer` }
  }
  if (EXECUTABLE_MIME.test(mimeType) && !CONTAINER.has(ext)) {
    return { level: 'high', reason: 'The website says this is a program, but the file name hides that' }
  }
  if (CONTAINER.has(ext)) {
    return { level: 'medium', reason: `Archives and installers (.${ext}) can contain hidden programs` }
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostnameOf(sourceUrl))) {
    return { level: 'medium', reason: 'This file comes from a bare IP address instead of a named website' }
  }
  return { level: 'safe', reason: 'No obvious threats detected' }
}
