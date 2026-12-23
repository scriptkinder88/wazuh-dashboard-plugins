/* The two calls of the wazuh plugin's ResourcesHandler('lists') that the CIS-CAT tab uses. */
import { WzRequest } from './wz-request';

export class ResourcesHandler {
  constructor(private readonly resource: 'lists') {}

  private filesPath(fileName: string) {
    return `/${this.resource}/files/${fileName}`;
  }

  async getFileContent(fileName: string, relativeDirname?: string) {
    const result: any = await WzRequest.apiReq('GET', this.filesPath(fileName), {
      params: { raw: true, relative_dirname: relativeDirname },
    });
    return (result || {}).data || '';
  }

  async updateFile(fileName: string, content: string, overwrite: boolean) {
    return WzRequest.apiReq('PUT', this.filesPath(fileName), {
      params: { overwrite },
      body: content.toString(),
      origin: 'raw',
    });
  }
}
