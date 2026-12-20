export async function api(path, { body, method = body ? 'POST' : 'GET', signal } = {}) {
  const response = await fetch('/api' + path, {
    method, signal,
    ...(body === undefined ? {} : {
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const error = new Error(data?.error || data?.message || 'The server could not complete the request.');
    error.status = response.status;
    throw error;
  }
  if (data === null) throw new Error('The API returned an unexpected response.');
  return data;
}

export const teamPath = (area, code) => '/' + area + '/team/' + encodeURIComponent(code);
export const userTasks = id => '/tasks/user/' + id + '/subtasks';
