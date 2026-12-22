'use strict';const token=location.hash.slice(1);const field=document.getElementById('accept-token');const button=document.getElementById('accept-button');if(/^[A-Za-z0-9_-]{43}$/.test(token)){field.value=token;button.disabled=false;}

