// Supabase Configuration
const SUPABASE_URL = 'https://skybpqnrmiveithmdnsh.supabase.co';
const SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InNreWJwcW5ybWl2ZWl0aG1kbnNoIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzYzMTI2MjQsImV4cCI6MjA5MTg4ODYyNH0.Krgbgw9fkXQuK3rKlvzmpdds5oEXsSqAtjlZ4EUZNfA';

const supabaseClient = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: {
    storage: window.sessionStorage,
    autoRefreshToken: true,
    persistSession: true
  }
});
