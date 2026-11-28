document.querySelectorAll('.relleno[data-ancho]').forEach(function (el) {
  el.style.width = Math.min(100, parseInt(el.dataset.ancho, 10) || 0) + '%';
});
document.querySelectorAll('form.confirmar').forEach(function (f) {
  f.addEventListener('submit', function (e) {
    if (!window.confirm(f.dataset.mensaje || '¿Confirma la acción?')) e.preventDefault();
  });
});
function zona(n) { return n <= 4 ? 'Bajo' : n < 10 ? 'Moderado' : n < 15 ? 'Alto' : 'Extremo'; }
var form = document.getElementById('form-riesgo');
if (form) {
  var calc = function (p, i, destino) {
    var n = (parseInt(form[p].value, 10) || 0) * (parseInt(form[i].value, 10) || 0);
    var el = document.getElementById(destino);
    el.textContent = n + ' · ' + zona(n);
    el.className = 'etiqueta z-' + zona(n).toLowerCase();
  };
  var actualizar = function () { calc('probabilidad', 'impacto', 'nivel-inh'); calc('prob_residual', 'imp_residual', 'nivel-res'); };
  form.addEventListener('input', actualizar);
  actualizar();
}
