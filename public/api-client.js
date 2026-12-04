const BanjaraAPI = {
  token: sessionStorage.getItem('banjara_jwt') || '',
  role: sessionStorage.getItem('banjara_role') || '',

  setSession(jwt, role) {
    this.token = jwt || '';
    this.role = role || '';
    if (jwt) {
      sessionStorage.setItem('banjara_jwt', jwt);
      sessionStorage.setItem('banjara_role', role || '');
    } else {
      sessionStorage.removeItem('banjara_jwt');
      sessionStorage.removeItem('banjara_role');
    }
  },

  sanitize(str) {
    return String(str || '').replace(/[<>]/g, '').trim();
  },

  async request(endpoint, options = {}) {
    const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
    if (this.token) headers.Authorization = `Bearer ${this.token}`;
    const fullUrl = endpoint.startsWith('/api/') && window.BACKEND_API_URL ? window.BACKEND_API_URL + endpoint : endpoint;
    const res = await fetch(fullUrl, { ...options, headers });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Security/Server error');
    return data;
  },

  async loginAdmin(loginId, password, mode = 'admin') {
    const res = await this.request('/api/auth/admin', {
      method: 'POST',
      body: JSON.stringify({ loginId, password, mode })
    });
    this.setSession(res.token, res.role);
    return res;
  },

  async loginTrainer(loginId, password) {
    const res = await this.request('/api/auth/trainer', {
      method: 'POST',
      body: JSON.stringify({ loginId, password })
    });
    this.setSession(res.token, 'trainer');
    return res;
  },

  async loginStudent(studentId, password) {
    const res = await this.request('/api/auth/student', {
      method: 'POST',
      body: JSON.stringify({ studentId, password })
    });
    this.setSession(res.token, 'student');
    return res;
  },

  async changeStudentPassword(newPassword) {
    return this.request('/api/student/change-password', {
      method: 'POST',
      body: JSON.stringify({ newPassword })
    });
  },

  async createAdmission(payload) {
    const res = await this.request('/api/admissions', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    if (res.token) this.setSession(res.token, 'student');
    return res;
  },

  async markAttendance(studentId, status, reason = '') {
    return this.request('/api/attendance/mark', {
      method: 'POST',
      body: JSON.stringify({ studentId, status, reason })
    });
  },

  async getBranchRevenue(branch = 'all') {
    return this.request(`/api/admin/revenue?branch=${encodeURIComponent(branch)}`);
  }
};

window.BanjaraAPI = BanjaraAPI;
